# secfeed — Security News Feed on Cloudflare Workers

Security news, vendor research, and the CVEs that matter, in one page that
updates itself. It's a single Cloudflare Worker in TypeScript, sized for the
**Workers Free plan** (no server, no GitHub Actions minutes).

```
                 ┌──────── cron "0,20,40 * * * *" ────────┐
                 │  one job per tick, rotating:           │
                 │  news:0  news:1  news:2  kev  critical  enrich
                 │    RSS/Atom feeds   NVD KEV  NVD crit.  EPSS + NVD lookups
                 └───────────────┬────────────────────────┘
                                 ▼  raw results
                           Workers KV
                                 ▲  merge, dedupe, score
                 ┌──────── cron "10,30,50 * * * *" ───────┐
                 │  rebuild → feed:v1                      │
                 └────────────────────────────────────────┘
   Browser ──► /            static site (public/, served free)
           ──► /api/feed.json   built feed (edge-cached 5 min, CORS *)
           ──► /rss.xml         your curated feed as RSS
           ──► /api/health      which sources are failing
```

## Why it's built this way

The free plan gives each invocation **10 ms of CPU** and **50 subrequests**.
Time spent waiting on `fetch()` or KV doesn't count, but parsing does. So:

- **One job per cron tick.** A tick fetches 4–5 feeds *or* one NVD query, never
  everything. Six jobs rotate every 20 min, so each source refreshes every 2 h.
- **Rebuild on its own cron**, 10 min after each fetch, so no run does both.
- **A lightweight regex RSS/Atom parser** instead of a full XML parser. It
  reads at most 400 KB per feed and the first 20 items.
- **Conditional GET** (`ETag` / `If-Modified-Since`): unchanged feeds return 304
  with no body.
- **NVD's `kevStartDate` filter** pulls only recent KEV additions instead of
  downloading and parsing the full CISA catalog.

Budget: 144 invocations/day, 144 KV writes/day (free limit 1,000) and about
540 KV reads/day for the jobs (free limit 100,000),
plus 2 of the 5 cron triggers an account gets.

If you see "Exceeded CPU" in the dashboard (Metrics → Errors), check which job
caused it in Workers Logs. Usually one oversized feed is the problem: move it
to its own batch, or drop `itemsPerFeed`. The $5 Workers Paid plan removes the
limit entirely.

## Setup

```bash
npm install
npx wrangler login

# optional but recommended: raises NVD's rate limit (free key from nvd.nist.gov)
npx wrangler secret put NVD_API_KEY
# optional: enables POST /api/run for manual runs
npx wrangler secret put ADMIN_TOKEN

npm run deploy      # creates the KV namespace on first deploy
```

The first few cron ticks fill the data. To fill it right away:

```bash
URL=https://secfeed.<your-subdomain>.workers.dev
for j in news:0 news:1 news:2 kev critical enrich rebuild; do
  curl -s -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "$URL/api/run?job=$j"; echo
done
```

### Custom domain

If `swayam.li` is on Cloudflare DNS, uncomment the `routes` block in
`wrangler.jsonc` (for example `secfeed.swayam.li`) and redeploy. Edge caching
for `/api/feed.json` only works on a custom domain; on `*.workers.dev` every
request reads KV, which is still well inside the free quota.

### Embedding in the Astro site

`/api/feed.json` sends `Access-Control-Allow-Origin: *`, so you can fetch it
client-side from any page, or at build time in Astro frontmatter:

```astro
---
const feed = await fetch("https://secfeed.swayam.li/api/feed.json").then(r => r.json());
---
<ul>{feed.cves.slice(0, 5).map(c => <li><a href={`https://nvd.nist.gov/vuln/detail/${c.id}`}>{c.id}</a> — score {c.score}</li>)}</ul>
```

## Local development

```bash
npm run dev                      # wrangler dev --test-scheduled
curl "localhost:8787/__scheduled?cron=0,20,40+*+*+*+*"     # run the current fetch job
curl "localhost:8787/__scheduled?cron=10,30,50+*+*+*+*"    # rebuild
npm test                         # parser, clustering, scoring, config checks
npm run typecheck
```

## Customising

All in `src/config.ts`:

- **`FEED_BATCHES`** — add or remove feeds. Keep each batch to about 4–5 feeds.
  Adding a batch means adding a `news:N` entry to `JOBS`.
- **`WATCHLIST`** — products you care about. A CVE mentioning one gets +40.
- **`LIMITS`** — how far back to look, how many items to keep, and the minimum
  score to show.

If you change the cron schedule, update `CRON_JOBS` / `CRON_REBUILD` too. A test
fails if they drift from `wrangler.jsonc`.

### How CVEs are scored (`src/build.ts → scoreCve`)

| Signal | Points |
|---|---|
| In CISA KEV (exploited in the wild) | +100 |
| …added to KEV in the last 7 days | +20 |
| EPSS probability | +60 × EPSS |
| CVSS ≥ 9 / ≥ 7 | +20 / +8 |
| Matches your watchlist | +40 |
| Mentioned in news | +5 per story (max 30) |

Only CVEs scoring at least 25 are shown, top 20.

CVEs come from three places: KEV additions (last 21 days), newly published
critical CVEs (last 2 days), and any CVE ID found in an article. An ID seen only
in the news gets EPSS right away, and NVD details a few at a time (4 per run)
to respect NVD rate limits.

### Dedupe

News stories are grouped when they share a canonical URL (tracking parameters
stripped), a CVE ID, or a title with at least 50% token overlap. The earliest
report leads; the others show as "Also: …".

## Notes

- Only titles, a short summary, and a link are stored and shown, never full
  articles.
- Feed URLs change now and then. `/api/health` and the dots in the page footer
  show which sources are failing and why.
- KV is eventually consistent (changes take up to about 60 s to reach every
  location). That doesn't matter at this refresh rate.
