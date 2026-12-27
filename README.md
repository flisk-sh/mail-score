# Email Domain Score

Does mail from your domain go to spam, or can someone else send as you? One tool,
`check_email_domain(domain, dkim_selector?)`, reads the domain's MX, SPF, DKIM, DMARC, MTA-STS and TLS-RPT records and
answers with a 0-100 score and the exact records to add. No account, key, database or AI model.

Live at https://mail-score.flisk.si.

## What to ask

- "Why does mail from example.com go to spam?"
- "Can anyone send mail pretending to be example.com?"
- "Check the SPF of example.com. Is it over the 10 lookup limit?"
- "Check DKIM for example.com with selector s2048."
- "I added the records. Check again." (the tool takes `fresh: true`)

## Connect

<a href="https://mcps.flisk.si/#mail-score"><img width="380" height="200" src="https://mcps.flisk.si/card/mail-score.svg" alt="Email Domain Score MCP server"></a>

A remote MCP server, Streamable HTTP, no authentication, at
`https://mail-score.flisk.si/mcp`

- Claude Code: `claude mcp add --transport http mail-score https://mail-score.flisk.si/mcp`
- claude.ai: Settings, Connectors, Add custom connector, paste the address.
- Claude Code plugin (the tool and a short skill):
  `/plugin marketplace add flisk-sh/mail-score`, then `/plugin install mail-score@flisk-mail-score`.

JSON API: `GET /api/check?domain=example.com` (optional `&dkim_selector=s1`, `&fresh=1` skips the cache).
Every call and answer: `/openapi.json` (`public/openapi.json`). Everybody together may start 5,000 new checks a day.

Privacy: `/privacy`.

## Score

| Check | Points | Notes |
|---|---|---|
| MX | 15 | An address without MX gets 5. A null MX (`0 .`) is a valid choice. |
| SPF | 30 | One record, at most 10 DNS lookups, no errors, ends in `~all` or `-all`. |
| DKIM | 15 | See below. |
| DMARC | 30 | Missing 0; `p=none` 10, with reports 18; `quarantine` with reports 27; `reject` with reports 30. |
| MTA-STS | 5 | Record, readable policy file that lists every MX, `mode: enforce`. |
| TLS-RPT | 5 | One record with `rua=`. |

DKIM keys can only be looked up by name (the selector). When none is found at common selectors and you gave none,
that is not a fail: DKIM is left out and the score is taken from the other 85 points. A selector you give that has no
key is a miss.

A check whose lookups did not all work is "unknown" and is left out of the score too: SPF with an `include:` or
`redirect=` that failed or uses a macro, or MTA-STS when the policy host's address could not be looked up. An empty
(revoked) key found only by guessing selectors counts as not found.

DMARC advice moves one step at a time: monitor with `p=none` and read the reports, then `quarantine`, then `reject`.

## Limits

- DNS comes from `https://cloudflare-dns.com/dns-query`: at most 44 queries a check, 4 s each, 12 s together,
  64 KB an answer, 256 KB for all answers together.
- An SPF record over 4096 characters is not read (SPF is then "unknown"), DKIM and DMARC records are cut to that
  length, and only the first 20 MX hosts are used.
- SPF recursion stops at depth 10 or after about 30 lookups; the count is then reported as "at least".
- The only other request is `https://mta-sts.<domain>/.well-known/mta-sts.txt`: 64 KB, 5 s, no redirects, public
  addresses only.
- 60 uncached checks per client per hour (600 for Anthropic's shared outbound addresses), 8 at once. Counted in the
  memory of one Worker isolate, so it slows abuse down and is not a hard quota.
- Results are cached for 10 minutes. The Cache API keeps nothing on `workers.dev`; it needs the custom domain.
- Cloudflare free plan: 100,000 requests a day shared by the account, 10 ms CPU and 50 subrequests per request.

## What it cannot tell

- Whether messages are really signed, aligned, delivered or put in spam. It sends and reads no mail.
- IP or domain reputation, blocklists, content filtering, reverse DNS of your sending servers.
- Which services send as your domain. A suggested SPF record is a starting point; add your senders before publishing.
- DKIM keys under selectors it did not try, or whether the private key matches.
- SPF: macros are not expanded, and the separate limits on void lookups and on addresses per `mx` are not checked.
- DMARC: no Public Suffix List; for a subdomain it takes the nearest parent that has a record. Report addresses at
  other domains are not checked for authorisation.
- Whether the report mailboxes it suggests exist.
- Whether the MX hosts resolve or accept mail.
- Anything about a name that is a CNAME (such as many `www.` names): it gets no score.

## Develop

```sh
bun install
bun test
bun run typecheck
bun run dev      # http://localhost:8793 (needs Node: wrangler dev cannot forward requests under Bun)
bun run build    # wrangler deploy --dry-run
```

`src/core/` is reusable (MCP, routes, safe fetch, rate limit, cache); `src/product/` is the tool; `public/` is the
static page.

MIT licence.
