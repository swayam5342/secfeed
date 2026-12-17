<div align="center">

<img src="public/favicon.svg" width="88" height="88" alt="secfeed">

# secfeed

**The CVEs that matter, every 2 hours.**

`secfeed` is a security news page that updates itself, written in **TypeScript** as a single **Cloudflare Worker**. It pulls **RSS and Atom feeds** from news sites and vendors, ranks new CVEs by **CISA KEV, EPSS, CVSS and a watchlist**, groups duplicate stories, and serves the result as a page, **JSON** and **RSS**. It is sized to run on the **Workers Free plan**.

[![TypeScript](https://img.shields.io/badge/TypeScript-7-4cb3f0?style=flat-square&logo=typescript&logoColor=white&labelColor=0d3a55)](package.json)
[![Cloudflare Workers](https://img.shields.io/badge/runs%20on-Cloudflare%20Workers-4cb3f0?style=flat-square&logo=cloudflareworkers&logoColor=white&labelColor=0d3a55)](wrangler.jsonc)
[![Plan](https://img.shields.io/badge/plan-Workers%20Free-4cb3f0?style=flat-square&logo=cloudflare&logoColor=white&labelColor=0d3a55)](#why-it-fits-the-free-plan)
[![Storage](https://img.shields.io/badge/storage-Workers%20KV-4cb3f0?style=flat-square&logo=cloudflare&logoColor=white&labelColor=0d3a55)](#architecture)
[![RSS](https://img.shields.io/badge/feed-RSS%20%26%20JSON-4cb3f0?style=flat-square&logo=rss&logoColor=white&labelColor=0d3a55)](#api-reference)

[**Website**](https://secfeed.swayam.li/) &nbsp;&middot;&nbsp; [API](#api-reference) &nbsp;&middot;&nbsp; [Configuration](#configuration) &nbsp;&middot;&nbsp; [CVE Scoring](#cve-scoring) &nbsp;&middot;&nbsp; [Architecture](#architecture)

</div>

<br>

## Table of Contents

| | |
| :--- | :--- |
| **Overview** | [How It Works](#how-it-works) &middot; [Features](#features) &middot; [Why It Fits the Free Plan](#why-it-fits-the-free-plan) |
| **Setup** | [Prerequisites](#prerequisites) &middot; [Running the Worker](#running-the-worker) &middot; [Option A: Deploy to Cloudflare (Recommended)](#option-a-deploy-to-cloudflare-recommended) &middot; [Option B: Locally (wrangler dev)](#option-b-locally-wrangler-dev) |
| **API** | [API Reference](#api-reference) &middot; [`GET /api/feed.json`](#get-apifeedjson---built-feed) &middot; [`GET /rss.xml`](#get-rssxml---rss-feed) &middot; [`GET /api/health`](#get-apihealth---service-status) &middot; [`POST /api/run`](#post-apirun---run-a-job-now) |
| **Use** | [Examples (CURL)](#examples-curl) &middot; [Embedding in Another Site](#embedding-in-another-site) |
| **Reference** | [Configuration](#configuration) &middot; [CVE Scoring](#cve-scoring) &middot; [Architecture](#architecture) &middot; [Verification & Testing](#verification--testing) |

<br>

## How It Works

| | Step | What happens |
| :---: | :--- | :--- |
| 1 | **Fetch** | A cron at `:00`, `:20` and `:40` runs one of 6 jobs in turn: `news:0`, `news:1`, `news:2` (RSS/Atom feeds), `kev` (NVD KEV additions), `critical` (new critical CVEs), `enrich` (EPSS and NVD lookups). Each source refreshes every 2 hours. |
| 2 | **Store** | Each job writes its raw result to Workers KV. A failed fetch keeps the last good items. |
| 3 | **Rebuild** | A second cron at `:10`, `:30` and `:50` merges everything in KV, groups duplicate stories, scores CVEs and writes the published feed to `feed:v1`. |
| 4 | **Serve** | `public/` is served as static files. `/api/feed.json`, `/rss.xml` and `/api/health` are read from KV, with the first two cached at the edge. |

<details>
<summary><b>Diagram</b></summary>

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
   Browser ──► /                static site (public/, served free)
           ──► /api/feed.json   built feed (edge-cached 5 min, CORS *)
           ──► /rss.xml         the curated feed as RSS
           ──► /api/health      which sources are failing
```

</details>

<br>

## Features

| Feature | What it means |
| :--- | :--- |
| **12 sources** | News (The Hacker News, Krebs, SecurityWeek, The Record, Dark Reading, Schneier, SANS ISC), vendors (Microsoft MSRC, Cisco Talos, Unit 42, Project Zero) and CISA advisories. |
| **Ranked CVEs** | KEV additions from the last 21 days, critical CVEs from the last 2 days, and any CVE ID found in an article, scored and cut to the top 20. |
| **Dedupe** | Stories are grouped when they share a canonical URL (tracking parameters stripped), a CVE ID, or a title with at least 50% token overlap. The earliest report leads; the rest show as "Also: …". |
| **Clean summaries** | HTML, CDATA and entities are stripped, and so are WordPress "The post … appeared first on …" footers and "Read more…" stubs. Summaries are cut to 280 characters. |
| **Three outputs** | A newspaper-style page, JSON with `Access-Control-Allow-Origin: *`, and RSS 2.0. |
| **Self-reporting** | `/api/health` and the dots in the page footer show which sources fail and why. |

<br>

## Why It Fits the Free Plan

The Workers Free plan gives each invocation **10 ms of CPU** and **50 subrequests**. Time spent waiting on `fetch()` or KV doesn't count; parsing does.

| Decision | Why |
| :--- | :--- |
| **One job per cron tick** | A tick fetches 4 or 5 feeds *or* one NVD query, never everything. |
| **Rebuild on its own cron** | 10 minutes after each fetch, so no run both fetches and rebuilds. |
| **Regex RSS/Atom parser** | A full XML parser costs too much CPU. It reads at most 400 KB per feed and the first 20 items. |
| **Conditional GET** | `ETag` and `If-Modified-Since`: unchanged feeds answer 304 with no body. |
| **NVD `kevStartDate` filter** | Pulls only recent KEV additions instead of downloading and parsing the full CISA catalog. |
| **Job picked from the clock** | No cursor to store, so no extra KV write. |

Budget: 144 invocations a day, 144 KV writes a day (free limit 1,000), about 540 KV reads a day for the jobs (free limit 100,000), and 2 of the 5 cron triggers an account gets.

> [!TIP]
> If the dashboard shows "Exceeded CPU" (Metrics → Errors), find the job in Workers Logs. Usually one oversized feed is the cause: move it to its own batch or lower `itemsPerFeed`. The $5 Workers Paid plan removes the limit.

<br>

## Prerequisites

| Requirement | When |
| :--- | :--- |
| **Cloudflare account** | Always. The Free plan is enough. |
| **Node.js and npm** | To install, test and deploy with Wrangler. |
| **NVD API key** | Optional, recommended. Raises NVD's rate limit; free from [nvd.nist.gov](https://nvd.nist.gov/developers/request-an-api-key). |

<br>

## Running the Worker

### Option A: Deploy to Cloudflare (Recommended)

**1. Clone and install**

```bash
git clone https://github.com/swayam5342/secfeed.git
cd secfeed
npm install
npx wrangler login
```

**2. Create the KV namespace**

```bash
npx wrangler kv namespace create KV
```

Put the `id` it prints into `kv_namespaces` in `wrangler.jsonc` (the one there belongs to the live site), and set `SITE_URL` under `vars` to your own URL.

**3. Set secrets**

```bash
npx wrangler secret put NVD_API_KEY   # optional, raises NVD's rate limit
npx wrangler secret put ADMIN_TOKEN   # optional, enables POST /api/run
```

> [!IMPORTANT]
> `POST /api/run` is turned off unless `ADMIN_TOKEN` is set, and then needs `Authorization: Bearer <token>`. Use a long random value.

**4. Deploy**

```bash
npm run deploy
```

**5. Fill the data now** (otherwise the first cron ticks do it over 2 hours)

```bash
URL=https://secfeed.<your-subdomain>.workers.dev
for j in news:0 news:1 news:2 kev critical enrich rebuild; do
  curl -s -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "$URL/api/run?job=$j"; echo
done
```

> [!NOTE]
> This repo is connected to Cloudflare Workers Builds, so a push to `main` deploys the live site. Edge caching for `/api/feed.json` and `/rss.xml` only works on a custom domain. To add one, use the dashboard (Workers → secfeed → Settings → Domains & Routes), or add `"routes": [{ "pattern": "secfeed.example.com", "custom_domain": true }]` to `wrangler.jsonc`.

### Option B: Locally (wrangler dev)

**1. Configure environment variables**

```bash
cp .dev.vars.example .dev.vars
```

```env
NVD_API_KEY=
ADMIN_TOKEN=change-me
```

**2. Run it**

```bash
npm run dev                                                  # wrangler dev --test-scheduled
curl "localhost:8787/__scheduled?cron=0,20,40+*+*+*+*"     # run the current fetch job
curl "localhost:8787/__scheduled?cron=10,30,50+*+*+*+*"    # rebuild
```

<br>

## API Reference

| Method | Route | Purpose | Auth |
| :--- | :--- | :--- | :--- |
| `GET` | [`/api/feed.json`](#get-apifeedjson---built-feed) | Built feed | none |
| `GET` | [`/rss.xml`](#get-rssxml---rss-feed) | RSS feed | none |
| `GET` | [`/api/health`](#get-apihealth---service-status) | Service status | none |
| `POST` | [`/api/run?job=<job>`](#post-apirun---run-a-job-now) | Run a job now | Bearer token |

Every other path is the static site in `public/`; unknown paths get `404.html`.

### `GET /api/feed.json` - Built Feed

The whole published feed. Sends `Cache-Control: public, max-age=300` and `Access-Control-Allow-Origin: *`.

**Status Code:** `200 OK`, or `503` before the first rebuild.

<details open>
<summary><b>Response</b></summary>

```json
{
  "generatedAt": "2026-12-17T17:12:17.205Z",
  "cves": [
    {
      "id": "CVE-2026-145705",
      "description": "Out-of-bounds read in Windows HTTP.sys allows an unauthorized attacker…",
      "published": "2026-12-08T18:24:07.037Z",
      "cvss": 7.5,
      "severity": "HIGH",
      "kev": { "added": "2026-12-16", "name": "Microsoft Windows Out-of-bounds Read Vulnerability", "due": "2026-12-19" },
      "score": 223,
      "reasons": ["Exploited in the wild (CISA KEV)", "Added to KEV this week", "EPSS 74.6%", "Watchlist: windows", "In 2 articles"],
      "watchlist": ["windows"],
      "epss": 0.74583,
      "percentile": 0.99513,
      "articles": [
        { "title": "Microsoft Flags In-the-Wild Exploitation of IIS2Bleed Vulnerability", "url": "https://www.securityweek.com/microsoft-flags-in-the-wild-exploitation-of-iis2bleed-vulnerability/", "source": "SecurityWeek" }
      ]
    }
  ],
  "news": [
    {
      "id": "https://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html",
      "title": "Cisco Discloses Actively Exploited CVSS 10.0 VPN RCE Flaw in ASA and FTD Firewalls",
      "url": "https://thehackernews.com/2026/12/cisco-discloses-actively-exploited-cvss.html",
      "source": "The Hacker News",
      "sourceId": "thn",
      "category": "news",
      "published": "2026-12-16T18:49:03.000Z",
      "summary": "A critical flaw in Cisco Secure Firewall ASA and FTD softwar…",
      "cves": ["CVE-2026-131524"],
      "alsoCoveredBy": [
        { "source": "SecurityWeek", "url": "https://www.securityweek.com/code-execution-flaw-in-cisco-firewalls-exploited-in-attacks/" }
      ]
    }
  ],
  "vendor": [],
  "sources": [{ "id": "thn", "name": "The Hacker News", "category": "news", "ok": true, "checkedAt": "2026-12-17T17:11:03.693Z", "items": 20 }],
  "jobs": { "kev": "2026-12-17T17:00:16.314Z", "news:0": "2026-12-17T17:11:05.094Z" }
}
```

</details>

<details>
<summary><b>Error Response (503)</b></summary>

```json
{ "error": "feed not built yet" }
```

</details>

### `GET /rss.xml` - RSS Feed

RSS 2.0 with the top 10 CVEs (KEV ones prefixed `[KEV]`) and the 50 newest stories. Sends `Cache-Control: public, max-age=600`.

**Status Code:** `200 OK`, or `503` with the text `feed not built yet`.

### `GET /api/health` - Service Status

When each job last ran and which sources are failing. `ok` is `false` if any source fails.

**Status Code:** `200 OK`, or `503` before the first rebuild.

<details>
<summary><b>Response</b></summary>

```json
{
  "ok": true,
  "generatedAt": "2026-12-17T17:12:17.205Z",
  "jobs": {
    "kev": "2026-12-17T17:00:16.314Z",
    "critical": "2026-12-17T17:04:17.382Z",
    "enrich": "2026-12-17T17:04:35.874Z",
    "news:0": "2026-12-17T17:11:05.094Z",
    "news:1": "2026-12-17T16:20:28.348Z",
    "news:2": "2026-12-17T17:10:39.200Z"
  },
  "failing": [],
  "counts": { "cves": 20, "news": 69, "vendor": 45 }
}
```

</details>

<details>
<summary><b>Error Response (503)</b></summary>

```json
{ "ok": false, "error": "feed not built yet", "nextJob": "kev" }
```

</details>

### `POST /api/run` - Run a Job Now

Runs one job right away. `job` is one of `news:0`, `news:1`, `news:2`, `kev`, `critical`, `enrich`, or `rebuild` to publish.

| | |
| :--- | :--- |
| **Auth** | `Authorization: Bearer <ADMIN_TOKEN>` |
| **Status codes** | `200` done, `400` unknown job, `401` no or wrong token, or `ADMIN_TOKEN` not set |

<details>
<summary><b>Response</b></summary>

```json
{ "ok": true, "job": "kev" }
```

</details>

<details>
<summary><b>Error Responses (400 / 401)</b></summary>

```json
{ "error": "unknown job", "jobs": ["news:0", "news:1", "news:2", "kev", "critical", "enrich"] }
```

```json
{ "error": "unauthorized" }
```

</details>

<br>

## Examples (CURL)

<details open>
<summary><b>Top 5 CVEs</b> (<code>feed.json</code>)</summary>

```bash
curl -s https://secfeed.swayam.li/api/feed.json | jq '.cves[:5][] | {id, score, reasons}'
```

</details>

<details>
<summary><b>Failing sources</b> (<code>health</code>)</summary>

```bash
curl -s https://secfeed.swayam.li/api/health | jq '.failing'
```

</details>

<details>
<summary><b>Rebuild the feed now</b> (<code>run</code>)</summary>

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" "https://secfeed.swayam.li/api/run?job=rebuild"
# {"ok":true,"job":"rebuild"}
```

</details>

<br>

## Embedding in Another Site

`/api/feed.json` sends `Access-Control-Allow-Origin: *`, so a page can fetch it in the browser, or a static site can read it at build time. In Astro frontmatter:

```astro
---
const feed = await fetch("https://secfeed.swayam.li/api/feed.json").then(r => r.json());
---
<ul>{feed.cves.slice(0, 5).map(c => <li><a href={`https://nvd.nist.gov/vuln/detail/${c.id}`}>{c.id}</a>, score {c.score}</li>)}</ul>
```

<br>

## Configuration

**Environment** (secrets via `wrangler secret put`, `SITE_URL` in `wrangler.jsonc`):

| Variable | Default | Purpose |
| :--- | :--- | :--- |
| `NVD_API_KEY` | unset | Raises NVD's rate limit. |
| `ADMIN_TOKEN` | unset | Enables `POST /api/run`. |
| `SITE_URL` | `https://secfeed.swayam.li` | Channel link in the RSS output. |

**Code** (all in `src/config.ts`):

| Setting | Purpose |
| :--- | :--- |
| `FEED_BATCHES` | The feeds, in batches of 4 or 5. A new batch also needs a `news:N` entry in `JOBS`. |
| `WATCHLIST` | Products you care about. A CVE that mentions one gets +40. |
| `LIMITS` | How far back to look, how many items to keep, and the minimum score to show. |
| `CRON_JOBS`, `CRON_REBUILD` | Must match `triggers.crons` in `wrangler.jsonc`; a test fails if they drift. |

<details>
<summary><b><code>LIMITS</code> defaults</b></summary>

| Key | Default | Meaning |
| :--- | :--- | :--- |
| `itemsPerFeed` | `20` | Items parsed per feed. |
| `feedByteCap` | `400000` | Stop reading a feed after this many bytes. |
| `kevWindowDays` | `21` | KEV additions to look at. |
| `criticalWindowDays` | `2` | Newly published critical CVEs to look at. |
| `criticalMax` | `60` | Most critical CVEs fetched per run. |
| `nvdLookupsPerRun` | `4` | NVD details fetched for CVEs seen only in the news. |
| `newsMaxAgeDays` | `7` | Oldest news story kept. |
| `vendorMaxAgeDays` | `30` | Oldest vendor story kept. |
| `newsMax` | `150` | Most news stories kept. |
| `vendorMax` | `60` | Most vendor stories kept. |
| `cvesMax` | `20` | Most CVEs shown. |
| `cveMinScore` | `25` | Lowest score shown. |
| `descriptionMax` | `400` | CVE description length. |
| `summaryMax` | `280` | Story summary length. |

</details>

<br>

## CVE Scoring

From `scoreCve` in `src/build.ts`:

| Signal | Points |
| :--- | :--- |
| In CISA KEV (exploited in the wild) | +100 |
| Added to KEV in the last 7 days | +20 |
| EPSS probability | +60 × EPSS |
| CVSS ≥ 9 / ≥ 7 | +20 / +8 |
| Matches the watchlist | +40 |
| Mentioned in the news | +5 per story (max 30) |

Only CVEs scoring at least 25 are shown, top 20. A CVE ID seen only in the news gets EPSS right away and NVD details 4 at a time, to respect NVD rate limits.

<br>

## Architecture

| File | Responsibility |
| :--- | :--- |
| `src/index.ts` | HTTP routes, edge caching, the `scheduled` handler. |
| `src/jobs.ts` | The 6 jobs, picking a job from the clock, the rebuild. |
| `src/rss.ts` | Regex RSS/Atom parser, text cleanup, capped body reads. |
| `src/nvd.ts` | NVD and EPSS clients; trims NVD records to a compact shape. |
| `src/build.ts` | Story grouping, CVE scoring, the published feed. |
| `src/config.ts` | Feeds, watchlist, jobs, cron strings, limits. |
| `public/` | The static site, `404.html`, `robots.txt`, `sitemap.xml`, `llms.txt`. |

> [!NOTE]
> Only titles, a short summary and a link are stored and shown, never full articles. Every story links to its publisher.

> [!WARNING]
> Feed URLs change now and then, and some sites block Cloudflare Workers (BleepingComputer answers 403, so it was removed). Check `/api/health` after adding a feed.

KV is eventually consistent: a change takes up to about 60 seconds to reach every location, which doesn't matter at this refresh rate.

<br>

## Verification & Testing

```bash
npm test           # parser, footer stripping, clustering, scoring, cron/config checks
npm run typecheck
```
