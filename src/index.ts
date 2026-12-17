import type { Env, Feed } from "./types";
import { CRON_INTERVAL_MIN, CRON_REBUILD, JOBS, type JobName } from "./config";
import { KEYS, jobForTime, rebuild, runJob } from "./jobs";
import { sortNewest } from "./build";

const CORS = { "Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET, OPTIONS" };

function json(body: unknown, status = 200, extra: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS, ...extra },
  });
}

const esc = (s: string) =>
  s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[c]!);

function renderRss(feed: Feed, site: string): string {
  const cveItems = feed.cves.slice(0, 10).map((c) => ({
    title: `${c.kev ? "[KEV] " : ""}${c.id}${c.kev?.name ? ` — ${c.kev.name}` : ""}`,
    link: `https://nvd.nist.gov/vuln/detail/${c.id}`,
    desc: [c.reasons.join(" · "), c.description].filter(Boolean).join("\n\n"),
    date: c.kev?.added ?? c.published,
    guid: `cve:${c.id}`,
  }));
  const stories = [...feed.news, ...feed.vendor]
    .sort(sortNewest)
    .slice(0, 50)
    .map((s) => ({
      title: `${s.title} (${s.source})`,
      link: s.url,
      desc: s.summary ?? "",
      date: s.published,
      guid: s.id,
    }));
  const items = [...cveItems, ...stories]
    .map(
      (i) => `<item><title>${esc(i.title)}</title><link>${esc(i.link)}</link>` +
        `<guid isPermaLink="false">${esc(i.guid)}</guid>` +
        (i.date ? `<pubDate>${new Date(i.date).toUTCString()}</pubDate>` : "") +
        `<description>${esc(i.desc)}</description></item>`,
    )
    .join("");
  return `<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>` +
    `<title>Security News Feed</title><link>${esc(site)}</link>` +
    `<description>RSS, vendor notes, and the CVEs that matter</description>` +
    `<lastBuildDate>${new Date(feed.generatedAt).toUTCString()}</lastBuildDate>${items}</channel></rss>`;
}

async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [ha, hb] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

/** Serve a KV-backed response through the edge cache so most hits skip KV. */
async function cached(req: Request, ctx: ExecutionContext, make: () => Promise<Response>) {
  const cache = caches.default;
  const key = new Request(new URL(req.url).toString(), { method: "GET" });
  const hit = await cache.match(key);
  if (hit) return hit;
  const res = await make();
  if (res.ok) ctx.waitUntil(cache.put(key, res.clone()));
  return res;
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);

    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });

    if (url.pathname === "/api/feed.json" && req.method === "GET") {
      return cached(req, ctx, async () => {
        const body = await env.KV.get(KEYS.feed);
        if (!body) return json({ error: "feed not built yet" }, 503);
        return new Response(body, {
          headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "public, max-age=300", ...CORS },
        });
      });
    }

    if (url.pathname === "/rss.xml" && req.method === "GET") {
      return cached(req, ctx, async () => {
        const feed = await env.KV.get<Feed>(KEYS.feed, "json");
        if (!feed) return new Response("feed not built yet", { status: 503 });
        return new Response(renderRss(feed, env.SITE_URL ?? url.origin), {
          headers: { "Content-Type": "application/rss+xml; charset=utf-8", "Cache-Control": "public, max-age=600" },
        });
      });
    }

    if (url.pathname === "/api/health" && req.method === "GET") {
      const feed = await env.KV.get<Feed>(KEYS.feed, "json");
      if (!feed) return json({ ok: false, error: "feed not built yet", nextJob: jobForTime(Date.now()) }, 503);
      const failing = feed.sources.filter((s) => !s.ok);
      return json({
        ok: failing.length === 0,
        generatedAt: feed.generatedAt,
        jobs: feed.jobs,
        failing,
        counts: { cves: feed.cves.length, news: feed.news.length, vendor: feed.vendor.length },
      });
    }

    // Manual trigger, handy for the first fill: POST /api/run?job=news:0
    // (one job per request; finish with job=rebuild to publish).
    if (url.pathname === "/api/run" && req.method === "POST") {
      const token = env.ADMIN_TOKEN;
      const auth = req.headers.get("Authorization") ?? "";
      if (!token || !(await timingSafeEqual(auth, `Bearer ${token}`))) return json({ error: "unauthorized" }, 401);
      const job = url.searchParams.get("job");
      if (job === "rebuild") {
        await rebuild(env);
        return json({ ok: true, job });
      }
      if (!job || !(JOBS as readonly string[]).includes(job)) return json({ error: "unknown job", jobs: JOBS }, 400);
      await runJob(env, job as JobName);
      return json({ ok: true, job });
    }

    // Everything else is the static site in ./public (served before the Worker
    // runs for paths that match a file; this covers the rest, e.g. 404s).
    return env.ASSETS.fetch(req);
  },

  async scheduled(controller: ScheduledController, env: Env, ctx: ExecutionContext) {
    // The minute check also catches rebuild ticks if the cron string ever differs in format.
    const minute = new Date(controller.scheduledTime).getUTCMinutes();
    if (controller.cron === CRON_REBUILD || minute % CRON_INTERVAL_MIN === 10) {
      ctx.waitUntil(rebuild(env));
      return;
    }
    ctx.waitUntil(runJob(env, jobForTime(controller.scheduledTime)));
  },
} satisfies ExportedHandler<Env>;
