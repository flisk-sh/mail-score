// DNS over HTTPS from one fixed resolver, with a query budget (the free plan allows 50 subrequests per request),
// a time limit and a size limit on every answer.

export const DOH = "https://cloudflare-dns.com/dns-query";
export const MAX_QUERIES = 44;
const MAX_ANSWER_BYTES = 64 * 1024;
/** All answers of one check together, so many large records cannot use up the Worker's CPU time. */
const MAX_TOTAL_BYTES = 256 * 1024;
const TYPES = { A: 1, MX: 15, TXT: 16, AAAA: 28 } as const;

export type RecordType = keyof typeof TYPES;

export interface Answer {
	/** "missing": the name does not exist. "failed": no usable answer, which says nothing about the record. */
	status: "ok" | "missing" | "failed";
	records: string[];
	/** The name is a CNAME, so the records are those of its target. */
	alias?: boolean;
}

export type Resolve = (name: string, type: RecordType) => Promise<Answer>;

/** A TXT answer as one string: the quoted chunks joined, with \" \\ and \DDD escapes undone. */
export function txt(data: string): string {
	if (!data.startsWith('"')) return data;
	const chunks = data.match(/"(?:[^"\\]|\\[\s\S])*"/g) ?? [];
	return chunks
		.map((c) =>
			c.slice(1, -1).replace(/\\(\d{3}|[\s\S])/g, (_, e: string) =>
				e.length === 3 ? String.fromCharCode(Number(e)) : e,
			),
		)
		.join("");
}

async function readAnswer(response: Response, count: (bytes: number) => number): Promise<string> {
	const reader = response.body?.getReader();
	if (!reader) return "";
	const decoder = new TextDecoder();
	let text = "";
	let size = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) return text + decoder.decode();
		size += value.byteLength;
		if (size > MAX_ANSWER_BYTES || count(value.byteLength) > MAX_TOTAL_BYTES) {
			await reader.cancel();
			throw new Error("answer too large");
		}
		text += decoder.decode(value, { stream: true });
	}
}

/** One resolver per check: repeated questions are answered from memory and do not count. */
export function createResolver(max = MAX_QUERIES, deadlineMs = 12_000): Resolve {
	const asked = new Map<string, Promise<Answer>>();
	const deadline = AbortSignal.timeout(deadlineMs);
	const failed: Answer = { status: "failed", records: [] };
	let total = 0;
	const count = (bytes: number) => (total += bytes);

	async function query(name: string, type: RecordType): Promise<Answer> {
		try {
			const response = await fetch(`${DOH}?name=${encodeURIComponent(name)}&type=${type}`, {
				headers: { accept: "application/dns-json" },
				signal: AbortSignal.any([deadline, AbortSignal.timeout(4000)]),
			});
			if (!response.ok) {
				await response.body?.cancel();
				return failed;
			}
			const body = JSON.parse(await readAnswer(response, count)) as {
				Status: number;
				Answer?: { type: number; data: string }[];
			};
			if (body.Status === 3) return { status: "missing", records: [] };
			if (body.Status !== 0) return failed;
			const records = (body.Answer ?? [])
				.filter((a) => a.type === TYPES[type])
				.map((a) => (type === "TXT" ? txt(a.data) : a.data));
			const alias = body.Answer?.some((a) => a.type === 5);
			return { status: "ok", records, ...(alias && { alias }) };
		} catch {
			return failed;
		}
	}

	return (name, type) => {
		const key = `${type} ${name.toLowerCase()}`;
		let answer = asked.get(key);
		if (!answer) {
			if (asked.size >= max) return Promise.resolve(failed);
			answer = query(name, type);
			asked.set(key, answer);
		}
		return answer;
	};
}
