import { test } from "node:test";
import assert from "node:assert/strict";
import { buildFeed, canonicalUrl, scoreCve, candidateCves } from "../src/build.ts";
import { jobForTime } from "../src/jobs.ts";
import { JOBS } from "../src/config.ts";
import type { FeedSource, NewsBatch } from "../src/types.ts";

const NOW = Date.parse("2026-12-17T12:00:00Z");
const h = (hoursAgo: number) => new Date(NOW - hoursAgo * 3_600_000).toISOString();

const SOURCES: FeedSource[][] = [
  [
    { id: "a", name: "Outlet A", url: "", category: "news" },
    { id: "b", name: "Outlet B", url: "", category: "news" },
  ],
  [{ id: "v", name: "Vendor V", url: "", category: "vendor" }],
];

const batches: NewsBatch[] = [
  {
    fetchedAt: h(0),
    feeds: {
      a: {
        checkedAt: h(0), ok: true,
        items: [
          { title: "Fortinet FortiGate zero-day exploited in ransomware attacks", url: "https://a.test/1?utm_source=x", published: h(5), cves: [] },
          { title: "Unrelated story about phishing kits", url: "https://a.test/2", published: h(3), cves: [] },
          { title: "Ancient story", url: "https://a.test/old", published: h(24 * 20), cves: [] },
        ],
      },
      b: {
        checkedAt: h(0), ok: true,
        items: [
          { title: "FortiGate zero-day exploited by ransomware gangs, Fortinet warns", url: "https://b.test/9", published: h(2), cves: ["CVE-2026-1111"] },
          { title: "Patch now: CVE-2026-1111 under attack", url: "https://b.test/10", published: h(1), cves: ["CVE-2026-1111"] },
        ],
      },
    },
  },
  {
    fetchedAt: h(0),
    feeds: { v: { checkedAt: h(0), ok: false, error: "HTTP 500", items: [] } },
  },
];

test("canonicalUrl strips tracking and www", () => {
  assert.equal(canonicalUrl("https://www.A.test/x/?utm_source=rss&id=3#top"), "https://a.test/x?id=3");
});

test("clusters same-event stories, keeps earliest as lead, drops stale", () => {
  const feed = buildFeed({
    batches, sources: SOURCES, now: NOW, jobs: {},
    kev: { fetchedAt: h(0), ok: true, records: [{ id: "CVE-2026-1111", cvss: 9.8, description: "Fortinet FortiOS SSL-VPN heap overflow", kev: { added: h(30).slice(0, 10) } }] },
    critical: null,
    enrich: { fetchedAt: h(0), epss: { "CVE-2026-1111": { epss: 0.5, percentile: 0.99 } }, details: {} },
  });
  assert.equal(feed.news.length, 2, JSON.stringify(feed.news.map((s) => s.title)));
  const forti = feed.news.find((s) => s.cves.includes("CVE-2026-1111"))!;
  assert.equal(forti.source, "Outlet A"); // earliest report leads
  assert.deepEqual(forti.alsoCoveredBy.map((x) => x.source), ["Outlet B"]);
  assert.ok(!feed.news.some((s) => s.title === "Ancient story"));

  const [top] = feed.cves;
  assert.equal(top.id, "CVE-2026-1111");
  // 100 KEV + 20 this week + 30 EPSS + 20 CVSS + 40 watchlist (fortinet) + 5 one story
  assert.equal(top.score, 215);
  assert.deepEqual(top.watchlist, ["fortinet"]);
  assert.equal(feed.sources.find((s) => s.id === "v")!.ok, false);
});

test("scoring: unknown low-signal CVE stays under the bar", () => {
  assert.ok(scoreCve({ id: "CVE-1" }, undefined, 1, NOW).score < 25);
  assert.equal(scoreCve({ id: "CVE-2", description: "nginx bug", cvss: 7.5 }, undefined, 0, NOW).score, 48);
});

test("candidateCves ranks news-only CVEs by mentions", () => {
  const { newsOnly, all } = candidateCves({ batches, sources: SOURCES, kev: null, critical: null });
  assert.deepEqual(newsOnly, ["CVE-2026-1111"]);
  assert.deepEqual(all, ["CVE-2026-1111"]);
});

test("job rotation covers every job once per cycle", () => {
  const seen = new Set<string>();
  for (let i = 0; i < JOBS.length; i++) seen.add(jobForTime(NOW + i * 20 * 60_000));
  assert.equal(seen.size, JOBS.length);
});

test("wrangler.jsonc crons match the constants the Worker checks", async () => {
  const { readFileSync } = await import("node:fs");
  const { CRON_JOBS, CRON_REBUILD } = await import("../src/config.ts");
  const cfg = readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8");
  const crons = JSON.parse(/"crons":\s*(\[[^\]]*\])/.exec(cfg)![1]);
  assert.deepEqual(crons, [CRON_JOBS, CRON_REBUILD]);
});
