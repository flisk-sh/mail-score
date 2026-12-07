// Everything from DNS goes in with textContent; there is no innerHTML here.
const $ = (id) => document.getElementById(id);
const el = (tag, text, className) => {
	const node = document.createElement(tag);
	if (text) node.textContent = text;
	if (className) node.className = className;
	return node;
};
const LABEL = { pass: "OK", partial: "Could be better", fail: "Missing or broken", unknown: "Not known", "not-needed": "Not needed" };

function record(r) {
	const box = el("div");
	const pre = el("pre");
	pre.tabIndex = 0;
	pre.append(el("code", r.value));
	const copy = el("button", "Copy");
	copy.type = "button";
	copy.setAttribute("aria-label", `Copy the value for ${r.name}`);
	copy.addEventListener("click", async () => {
		await navigator.clipboard.writeText(r.value);
		copy.textContent = "Copied";
	});
	box.append(el("p", r.type === "FILE" ? `File at ${r.name}` : `${r.type} record at ${r.name}`), pre, copy);
	return box;
}

function show(report) {
	$("score").textContent = `${report.domain}: ${report.score} / 100`;
	$("checks").replaceChildren(
		...report.checks.map((c) => {
			const item = el("li");
			item.append(el("strong", `${c.id.toUpperCase()}: `), el("span", LABEL[c.status], c.status), ` ${c.summary} ${c.fix ?? ""}`);
			return item;
		}),
	);
	const records = report.checks.flatMap((c) => c.records ?? []);
	$("publish").hidden = !records.length;
	$("records").replaceChildren(...records.map(record));
	$("found").textContent = report.found.join("\n") || "No mail records.";
	$("result").hidden = false;
	$("score").focus();
}

async function run() {
	const query = new URLSearchParams({ domain: $("domain").value.trim() });
	const selector = $("selector").value.trim();
	if (selector) query.set("dkim_selector", selector);
	const button = $("form").querySelector("button");
	button.disabled = true;
	$("result").hidden = true;
	$("status").textContent = "Checking...";
	try {
		const response = await fetch(`/api/check?${query}`);
		const body = await response.json();
		if (!response.ok) throw new Error(body.error);
		$("status").textContent = "";
		history.replaceState(null, "", `?${query}`);
		show(body);
	} catch (error) {
		$("status").textContent = error.message || "The check failed.";
	}
	button.disabled = false;
}

$("form").addEventListener("submit", (event) => {
	event.preventDefault();
	run();
});

const asked = new URLSearchParams(location.search);
if (asked.get("domain")) {
	$("domain").value = asked.get("domain");
	$("selector").value = asked.get("dkim_selector") ?? "";
	run();
}
