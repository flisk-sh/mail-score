// Everything from DNS goes in as text; there is no innerHTML here.
const $ = (id) => document.getElementById(id);
const el = (tag, className, ...children) => {
	const node = document.createElement(tag);
	if (className) node.className = className;
	node.append(...children);
	return node;
};
const LABEL = { pass: "OK", partial: "Could be better", fail: "Missing or broken", unknown: "Not known", "not-needed": "Not needed" };
/** What each record answers, in the order of the report. */
const ASKS = {
	mx: ["MX", "Where does mail for you go?"],
	spf: ["SPF", "Which servers may send as you?"],
	dkim: ["DKIM", "Is there a key to check your signature?"],
	dmarc: ["DMARC", "What happens to a fake?"],
	"mta-sts": ["MTA-STS", "Must mail to you travel encrypted?"],
	"tls-rpt": ["TLS-RPT", "Are you told when that fails?"],
};
/** What the DMARC policy asks a receiver to do with a message that only pretends to come from the domain. */
const FAKE = {
	reject: ["ok", "Refuse it", "Your domain asks mail servers to refuse this message."],
	quarantine: ["warn", "Put it in spam", "Your domain asks mail servers to put this message in spam."],
	none: ["bad", "Nothing", "Your domain does not ask mail servers to stop this message."],
};
const bar = (width) => {
	const node = el("span", "sk");
	node.style.width = `${width}px`;
	return node;
};

/** The message a stranger could send in the name of the domain. */
function fake(domain, answer, isPart) {
	return el("div", "card fake",
		el("div", "mail",
			el("p", "from", el("span", "", "From"), domain ? `billing@${domain}` : bar(170)),
			el("p", "from", el("span", "", "Subject"), "Your invoice is overdue"),
			el("p", "stamp", "Fake")),
		el("p", "does", el("span", "", "What a mail server is asked to do with it"), ...(answer ? [el("strong", answer[0], isPart ? `${answer[1]}, sometimes` : answer[1]), el("span", "", isPart ? answer[2].replace("this message", "only a part of such messages") : answer[2])] : [bar(130)])));
}

function record(r) {
	const pre = el("pre", "", el("code", "", r.value));
	pre.tabIndex = 0;
	const copy = el("button", "copy", "Copy");
	copy.type = "button";
	copy.setAttribute("aria-label", `Copy the value for ${r.name}`);
	copy.addEventListener("click", async () => {
		await navigator.clipboard.writeText(r.value);
		copy.textContent = "Copied";
	});
	return el("div", "record", el("p", "", r.type === "FILE" ? "File at " : `${r.type} record at `, el("code", "", r.name)), pre, copy);
}

const row = ([name, question], ...rest) => el("li", "", el("span", "id", name), el("div", "", el("h3", "", question), ...rest));

function placeholders(waiting) {
	const boxes = [fake(), el("ol", "card checks", ...Object.values(ASKS).map((a, i) => row(a, bar(150 + ((i * 53) % 90)))))];
	for (const b of boxes) if (waiting) b.classList.add("wait");
	$("shown").replaceChildren(...boxes);
}

function show(report) {
	// "p=" is in the summary with the policy that applies, a parent's for a subdomain included.
	const said = report.checks.find((c) => c.id === "dmarc")?.summary ?? "";
	const policy = /\bp=(none|quarantine|reject)\b/.exec(said)?.[1] ?? "none";
	const isPart = report.found.some((line) => line.startsWith("DMARC") && Number(/;\s*pct\s*=\s*(\d+)/i.exec(line)?.[1] ?? 100) < 100);
	const rows = report.checks.map((c) => {
		const found = report.found.filter((line) => line.split(/[: ]/)[0].toLowerCase() === c.id);
		return row(ASKS[c.id],
			el("p", "", el("span", c.status, LABEL[c.status]), ` ${c.summary}`),
			c.fix ? el("p", "fix", c.fix) : "",
			...(c.records ?? []).map(record),
			found.length ? el("details", "note", el("summary", "", "Found now"), el("ul", "", ...found.map((line) => el("li", "", el("code", "", line))))) : "");
	});
	$("shown").replaceChildren(fake(report.domain, FAKE[policy], isPart), el("ol", "card checks", ...rows));
	if (report.checks.some((c) => c.records?.length))
		$("shown").append(el("p", "note", "Replace anything in <angle brackets>. Change DMARC one step at a time and read its reports in between."));
	$("score").replaceChildren(el("b", "", String(report.score)), " of 100");
	$("facts").textContent = report.domain;
	$("verdict").hidden = false;
	$("score").focus({ preventScroll: true });
}

async function run() {
	const query = new URLSearchParams({ domain: $("domain").value.trim() });
	const selector = $("selector").value.trim();
	if (selector) query.set("dkim_selector", selector);
	const buttons = document.querySelectorAll(".btn, .try button");
	for (const b of buttons) b.disabled = true;
	$("verdict").hidden = true;
	$("status").textContent = "Checking...";
	placeholders(true);
	try {
		const response = await fetch(`/api/check?${query}`);
		const body = await response.json();
		if (!response.ok) throw new Error(body.error);
		$("status").textContent = "";
		history.replaceState(null, "", `?${query}`);
		show(body);
	} catch (error) {
		placeholders();
		$("status").textContent = error.message || "The check failed.";
	}
	for (const b of buttons) b.disabled = false;
}

$("form").addEventListener("submit", (event) => {
	event.preventDefault();
	run();
});
for (const button of document.querySelectorAll("[data-try]"))
	button.addEventListener("click", () => {
		$("domain").value = button.dataset.try;
		$("selector").value = "";
		run();
	});

const asked = new URLSearchParams(location.search);
if (asked.get("domain")) {
	$("domain").value = asked.get("domain");
	$("selector").value = asked.get("dkim_selector") ?? "";
	$("more").open = Boolean($("selector").value);
	void run(); // run() shows its own errors
} else placeholders();
