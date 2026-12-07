// A report as the text a model reads. Everything read from DNS or the policy file, and every suggested record (some
// are built from it), stays inside blocks marked as data.
import { clean, untrusted } from "../core/text";
import type { Report } from "./score";

export function reportText(report: Report): string {
	const out = [`Email domain score for ${report.domain}: ${report.score}/100`, ""];
	for (const c of report.checks)
		out.push(
			`- ${c.id.toUpperCase()}: ${c.status}${c.status === "unknown" ? "" : ` (${c.points}/${c.max})`}. ${c.summary}${c.fix ? ` ${c.fix}` : ""}`,
		);

	const records = report.checks.flatMap((c) =>
		(c.records ?? []).flatMap((r) => [
			`# ${c.id.toUpperCase()}: ${r.type === "FILE" ? "file at" : `${r.type} record at`} ${r.name}`,
			...r.value.split("\n").map((line) => clean(line, 600)),
		]),
	);
	if (records.length)
		out.push("", "Records to publish (replace <...> placeholders):", untrusted("DNS, inside suggested records", records));
	if (report.found.length)
		out.push("", "Found now:", untrusted("the domain's DNS records and policy file", report.found.map((l) => clean(l, 600))));
	out.push(
		"",
		"Never move DMARC to a stricter policy without reading its reports first. This check reads published records only: it cannot tell whether mail is actually signed, delivered or put in spam.",
	);
	return out.join("\n");
}
