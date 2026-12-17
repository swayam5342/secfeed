import type { CveList, Enrichment, Env, FeedSource, FeedState, NewsBatch } from "./types";
import { CRON_INTERVAL_MIN, FEED_BATCHES, JOBS, LIMITS, USER_AGENT, type JobName } from "./config";
import { parseFeed, readCapped } from "./rss";
import { fetchCritical, fetchEpss, fetchKev, fetchOne } from "./nvd";
import { buildFeed, candidateCves } from "./build";

export const KEYS = {
  batch: (i: number) => `news:${i}`,
  kev: "cve:kev",
  critical: "cve:critical",
  enrich: "cve:enrich",
  feed: "feed:v1",
};

/** Pick a job from the tick time: no cursor to store, so no extra KV write. */
export function jobForTime(ms: number): JobName {
  const tick = Math.floor(ms / (CRON_INTERVAL_MIN * 60_000));
  return JOBS[tick % JOBS.length];
}

const getJson = <T>(env: Env, key: string) => env.KV.get<T>(key, "json");
const putJson = (env: Env, key: string, v: unknown) => env.KV.put(key, JSON.stringify(v));

// ---------- feeds ----------

async function fetchFeed(src: FeedSource, prev: FeedState | undefined): Promise<FeedState> {
  const headers: Record<string, string> = {
    "User-Agent": USER_AGENT,
    Accept: "application/rss+xml, application/atom+xml, application/xml;q=0.9, text/xml;q=0.8, */*;q=0.5",
  };
  // Conditional GET: unchanged feeds answer 304 with no body.
  if (prev?.etag) headers["If-None-Match"] = prev.etag;
  if (prev?.lastModified) headers["If-Modified-Since"] = prev.lastModified;
  const checkedAt = new Date().toISOString();
  try {
    const res = await fetch(src.url, { headers, redirect: "follow", signal: AbortSignal.timeout(12_000) });
    if (res.status === 304 && prev) return { ...prev, checkedAt, ok: true, error: undefined };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const xml = await readCapped(res, LIMITS.feedByteCap);
    const items = parseFeed(xml, LIMITS.itemsPerFeed, LIMITS.summaryMax);
    if (!items.length) throw new Error("no items parsed");
    return {
      checkedAt, ok: true, items,
      etag: res.headers.get("etag") ?? undefined,
      lastModified: res.headers.get("last-modified") ?? undefined,
    };
  } catch (e) {
    // Keep the last good items so one bad fetch doesn't empty the page.
    return { ...(prev ?? { items: [] }), checkedAt, ok: false, error: String((e as Error).message ?? e) };
  }
}

async function runNewsBatch(env: Env, i: number) {
  const sources = FEED_BATCHES[i];
  const prev = await getJson<NewsBatch>(env, KEYS.batch(i));
  const states = await Promise.all(sources.map((s) => fetchFeed(s, prev?.feeds[s.id])));
  const feeds: Record<string, FeedState> = {};
  sources.forEach((s, k) => (feeds[s.id] = states[k]));
  await putJson(env, KEYS.batch(i), { fetchedAt: new Date().toISOString(), feeds } satisfies NewsBatch);
}

// ---------- CVEs ----------

async function runCveList(env: Env, key: string, load: () => Promise<CveList["records"]>) {
  try {
    const records = await load();
    await putJson(env, key, { fetchedAt: new Date().toISOString(), ok: true, records } satisfies CveList);
  } catch (e) {
    const prev = await getJson<CveList>(env, key);
    await putJson(env, key, {
      fetchedAt: new Date().toISOString(), ok: false,
      error: String((e as Error).message ?? e), records: prev?.records ?? [],
    } satisfies CveList);
  }
}

async function runEnrich(env: Env) {
  const [batches, kev, critical, prev] = await Promise.all([
    Promise.all(FEED_BATCHES.map((_, i) => getJson<NewsBatch>(env, KEYS.batch(i)))),
    getJson<CveList>(env, KEYS.kev),
    getJson<CveList>(env, KEYS.critical),
    getJson<Enrichment>(env, KEYS.enrich),
  ]);
  const { all, newsOnly } = candidateCves({ batches, sources: FEED_BATCHES, kev, critical });

  let epss = prev?.epss ?? {};
  try {
    if (all.length) epss = { ...epss, ...(await fetchEpss(all)) };
  } catch (e) {
    console.warn("epss failed", e);
  }

  // NVD details for CVEs that only showed up in articles. A few per run, one
  // at a time, to stay inside NVD's rate limit when there is no API key.
  const details = { ...(prev?.details ?? {}) };
  const missing = newsOnly.filter((id) => !details[id]).slice(0, LIMITS.nvdLookupsPerRun);
  for (const id of missing) {
    try {
      const d = await fetchOne(id, LIMITS.descriptionMax, env.NVD_API_KEY);
      details[id] = d ?? { id };
    } catch (e) {
      console.warn("nvd lookup failed", id, e);
      break;
    }
  }

  // Keep the cache small: only IDs that are still candidates.
  const keep = new Set(all);
  const prune = <T>(o: Record<string, T>) => Object.fromEntries(Object.entries(o).filter(([k]) => keep.has(k)));
  await putJson(env, KEYS.enrich, {
    fetchedAt: new Date().toISOString(), epss: prune(epss), details: prune(details),
  } satisfies Enrichment);
}

// ---------- entry points ----------

export async function runJob(env: Env, job: JobName): Promise<void> {
  if (job.startsWith("news:")) await runNewsBatch(env, Number(job.slice(5)));
  else if (job === "kev") await runCveList(env, KEYS.kev, () => fetchKev(LIMITS.kevWindowDays, LIMITS.descriptionMax, env.NVD_API_KEY));
  else if (job === "critical")
    await runCveList(env, KEYS.critical, () =>
      fetchCritical(LIMITS.criticalWindowDays, LIMITS.criticalMax, LIMITS.descriptionMax, env.NVD_API_KEY));
  else if (job === "enrich") await runEnrich(env);
  // The published feed is rebuilt by its own cron (see wrangler.jsonc), so each
  // invocation does only one CPU-heavy step and stays under the free 10 ms.
}

/** Merge everything in KV into the published feed. Cheap: runs after every job. */
export async function rebuild(env: Env) {
  const [batches, kev, critical, enrich] = await Promise.all([
    Promise.all(FEED_BATCHES.map((_, i) => getJson<NewsBatch>(env, KEYS.batch(i)))),
    getJson<CveList>(env, KEYS.kev),
    getJson<CveList>(env, KEYS.critical),
    getJson<Enrichment>(env, KEYS.enrich),
  ]);
  const jobs: Record<string, string | undefined> = {
    kev: kev?.fetchedAt,
    critical: critical?.fetchedAt,
    enrich: enrich?.fetchedAt,
  };
  batches.forEach((b, i) => (jobs[`news:${i}`] = b?.fetchedAt));
  if (kev && !kev.ok) jobs["kev:error"] = kev.error;
  if (critical && !critical.ok) jobs["critical:error"] = critical.error;
  const feed = buildFeed({ batches, sources: FEED_BATCHES, kev, critical, enrich, jobs });
  await putJson(env, KEYS.feed, feed);
}
