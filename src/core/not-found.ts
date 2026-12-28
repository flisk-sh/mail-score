// The answer to an address that is no page and no API: the shared header and a link to the front page.
import { SECURITY_HEADERS } from "./http";

const PAGE = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Page not found · Flisk</title>
<link rel="stylesheet" href="https://flisk.si/assets/fonts/flisk-sans.css?v=1">
<link rel="stylesheet" href="/shell.css">
<script src="https://flisk.si/assets/bar.js" defer></script></head>
<body>
<main>
<h1>Page not found</h1>
<p>There is no page at this address.</p>
<p><a href="/">Go to the front page</a></p>
</main>
</body>
</html>
`;

export function notFoundPage(method: string): Response {
	return new Response(method === "HEAD" ? null : PAGE, {
		status: 404,
		headers: {
			...SECURITY_HEADERS,
			// Like the front page's (public/_headers): the style of this site may load.
			"content-security-policy": "default-src 'none'; frame-ancestors 'none'; script-src https://flisk.si; style-src 'self' https://flisk.si 'unsafe-inline'; img-src 'self' https://flisk.si; font-src https://raw.githubusercontent.com; base-uri 'none'",
			"content-type": "text/html; charset=utf-8",
			"cache-control": "no-store",
		},
	});
}
