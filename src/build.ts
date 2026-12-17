import type {
  Category, CveDetail, CveList, Enrichment, Feed, FeedSource, Item, NewsBatch, ScoredCve, SourceStatus, Story,
} from "./types";
import { LIMITS, WATCHLIST } from "./config";

// ---------- URL + title normalisation ----------

const TRACKING = /^(utm_|fbclid$|gclid$|mc_cid$|mc_eid$|ref$|_hs)/i;

export function canonicalUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.hash = "";
    u.hostname = u.hostname.toLowerCase().replace(/^www\./, "");
    for (const k of [...u.searchParams.keys()]) if (TRACKING.test(k)) u.searchParams.delete(k);
    if (u.pathname.length > 1 && u.pathname.endsWith("/")) u.pathname = u.pathname.slice(0, -1);
    return u.toString();
  } catch {
    return raw;
  }
}

const STOP = new Set(
  ("with from that this have into over after amid about their they them what when where which while will " +
    "your more than been were being just says said report reports update updates new news week weekly").split(" "),
);

export function titleTokens(title: string): Set<string> {
  const out = new Set<string>();
  for (const w of title.toLowerCase().split(/[^a-z0-9-]+/)) {
    if (w.length >= 4 && !STOP.has(w)) out.add(w);
  }
  return out;
}

// ---------- clustering ----------

class DSU {
  p: number[];
  constructor(n: number) { this.p = Array.from({ length: n }, (_, i) => i); }
  find(x: number): number { while (this.p[x] !== x) x = this.p[x] = this.p[this.p[x]]; return x; }
  union(a: number, b: number) { this.p[this.find(a)] = this.find(b); }
}

interface Flat extends Item { source: FeedSource; key: string; time: number }

/**
 * Group stories about the same event: same canonical URL, a shared CVE ID,
 * or titles with Jaccard >= 0.5 (via an inverted index, so no O(n²) loop).
 */
export function cluster(items: Flat[]): Flat[][] {
  const dsu = new DSU(items.length);
  const byKey = new Map<string, number>();
  const byCve = new Map<string, number>();
  const index = new Map<string, number[]>();
  const tokens = items.map((it) => titleTokens(it.title));

  items.forEach((it, i) => {
    const k = byKey.get(it.key);
    if (k !== undefined) dsu.union(i, k); else byKey.set(it.key, i);

    for (const c of it.cves) {
      const j = byCve.get(c);
      if (j !== undefined) dsu.union(i, j); else byCve.set(c, i);
    }

    const overlap = new Map<number, number>();
    for (const t of tokens[i]) {
      const posting = index.get(t);
      if (posting) for (const j of posting) overlap.set(j, (overlap.get(j) ?? 0) + 1);
    }
    for (const [j, shared] of overlap) {
      if (shared < 2) continue;
      const union = tokens[i].size + tokens[j].size - shared;
      if (shared / union >= 0.5) dsu.union(i, j);
    }
    for (const t of tokens[i]) {
      const posting = index.get(t);
      if (posting) posting.push(i); else index.set(t, [i]);
    }
  });

  const groups = new Map<number, Flat[]>();
  items.forEach((it, i) => {
    const r = dsu.find(i);
    const g = groups.get(r);
    if (g) g.push(it); else groups.set(r, [it]);
  });
  return [...groups.values()];
}

// ---------- scoring ----------

const WATCH_RE = WATCHLIST.map((w) => [w, new RegExp(`\\b${w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`)] as const);
export function watchlistHits(c: CveDetail): string[] {
  const text = `${c.kev?.name ?? ""} ${c.description ?? ""}`.toLowerCase();
  if (!text.trim()) return [];
  return WATCH_RE.filter(([, re]) => re.test(text)).map(([w]) => w);
}

export function scoreCve(
  c: CveDetail,
  epss: { epss: number; percentile: number } | undefined,
  mentions: number,
  now = Date.now(),
): { score: number; reasons: string[]; watchlist: string[] } {
  let score = 0;
  const reasons: string[] = [];
  if (c.kev) {
    score += 100;
    reasons.push("Exploited in the wild (CISA KEV)");
    const added = Date.parse(c.kev.added);
    if (!Number.isNaN(added) && now - added < 7 * 86_400_000) {
      score += 20;
      reasons.push("Added to KEV this week");
    }
  }
  if (epss) {
    score += Math.round(epss.epss * 60);
    if (epss.epss >= 0.1) reasons.push(`EPSS ${(epss.epss * 100).toFixed(1)}%`);
  }
  if (c.cvss !== undefined) {
    if (c.cvss >= 9) { score += 20; reasons.push(`CVSS ${c.cvss}`); }
    else if (c.cvss >= 7) score += 8;
  }
  const watch = watchlistHits(c);
  if (watch.length) { score += 40; reasons.push(`Watchlist: ${watch.join(", ")}`); }
  if (mentions) {
    score += Math.min(5 * mentions, 30);
    reasons.push(`In ${mentions} article${mentions > 1 ? "s" : ""}`);
  }
  return { score, reasons, watchlist: watch };
}

// ---------- assembly ----------

export interface BuildInput {
  batches: (NewsBatch | null)[];
  sources: FeedSource[][];
  kev: CveList | null;
  critical: CveList | null;
  enrich: Enrichment | null;
  jobs: Record<string, string | undefined>;
  now?: number;
}

/** ISO timestamps sort correctly as plain strings (no locale-aware compare needed). */
export const sortNewest = (a: { published?: string }, b: { published?: string }) => {
  const x = a.published ?? "", y = b.published ?? "";
  return x < y ? 1 : x > y ? -1 : 0;
};

export function buildFeed(input: BuildInput): Feed {
  const now = input.now ?? Date.now();
  const flat: Flat[] = [];
  const statuses: SourceStatus[] = [];

  input.sources.forEach((batch, bi) => {
    for (const src of batch) {
      const st = input.batches[bi]?.feeds[src.id];
      statuses.push({
        id: src.id, name: src.name, category: src.category,
        ok: st?.ok ?? false, error: st ? st.error : "not fetched yet",
        checkedAt: st?.checkedAt, items: st?.items.length ?? 0,
      });
      for (const it of st?.items ?? []) {
        const time = it.published ? Date.parse(it.published) : NaN;
        flat.push({ ...it, source: src, key: canonicalUrl(it.url), time: Number.isNaN(time) ? 0 : time });
      }
    }
  });

  const maxAge = (c: Category) => (c === "news" ? LIMITS.newsMaxAgeDays : LIMITS.vendorMaxAgeDays) * 86_400_000;
  const fresh = flat.filter((it) => !it.time || now - it.time <= maxAge(it.source.category));

  // News gets clustered; vendor posts and advisories are each their own story.
  const newsItems = fresh.filter((it) => it.source.category === "news");
  const otherItems = fresh.filter((it) => it.source.category !== "news");

  const toStory = (group: Flat[]): Story => {
    // The earliest report leads; everyone else is "also covered by".
    const sorted = [...group].sort((a, b) => (a.time || Infinity) - (b.time || Infinity));
    const lead = sorted[0];
    const seen = new Set([lead.source.id]);
    const also: Story["alsoCoveredBy"] = [];
    for (const g of sorted.slice(1)) {
      if (seen.has(g.source.id)) continue;
      seen.add(g.source.id);
      also.push({ source: g.source.name, url: g.url });
    }
    return {
      id: lead.key,
      title: lead.title,
      url: lead.url,
      source: lead.source.name,
      sourceId: lead.source.id,
      category: lead.source.category,
      published: lead.published,
      summary: lead.summary,
      cves: [...new Set(group.flatMap((g) => g.cves))],
      alsoCoveredBy: also,
    };
  };

  const news = cluster(newsItems).map(toStory).sort(sortNewest).slice(0, LIMITS.newsMax);
  const vendor = cluster(otherItems).map(toStory).sort(sortNewest).slice(0, LIMITS.vendorMax);

  // ---- CVEs ----
  const details = new Map<string, CveDetail>();
  const merge = (c: CveDetail) => {
    const prev = details.get(c.id);
    details.set(c.id, prev ? { ...prev, ...c, kev: c.kev ?? prev.kev } : c);
  };
  for (const c of Object.values(input.enrich?.details ?? {})) merge(c);
  for (const c of input.critical?.records ?? []) merge(c);
  for (const c of input.kev?.records ?? []) merge(c);

  const articles = new Map<string, ScoredCve["articles"]>();
  for (const s of [...news, ...vendor]) {
    for (const id of s.cves) {
      const list = articles.get(id) ?? [];
      list.push({ title: s.title, url: s.url, source: s.source });
      articles.set(id, list);
      if (!details.has(id)) details.set(id, { id });
    }
  }

  const epss = input.enrich?.epss ?? {};
  const cves: ScoredCve[] = [...details.values()]
    .map((c) => {
      const arts = articles.get(c.id) ?? [];
      const s = scoreCve(c, epss[c.id], arts.length, now);
      return { ...c, ...s, epss: epss[c.id]?.epss, percentile: epss[c.id]?.percentile, articles: arts.slice(0, 5) };
    })
    .filter((c) => c.score >= LIMITS.cveMinScore)
    .sort((a, b) => b.score - a.score || sortNewest(a, b))
    .slice(0, LIMITS.cvesMax);

  return { generatedAt: new Date(now).toISOString(), cves, news, vendor, sources: statuses, jobs: input.jobs };
}

/** CVE IDs worth enriching: KEV + critical + anything the news mentions. */
export function candidateCves(input: Omit<BuildInput, "enrich" | "jobs">): { all: string[]; newsOnly: string[] } {
  const known = new Set<string>();
  for (const c of input.kev?.records ?? []) known.add(c.id);
  for (const c of input.critical?.records ?? []) known.add(c.id);
  const mentioned = new Map<string, number>();
  for (const b of input.batches) {
    for (const st of Object.values(b?.feeds ?? {})) {
      for (const it of st.items) for (const id of it.cves) mentioned.set(id, (mentioned.get(id) ?? 0) + 1);
    }
  }
  // Most-mentioned first, so the per-run NVD lookups go where they matter.
  const newsOnly = [...mentioned.entries()]
    .filter(([id]) => !known.has(id))
    .sort((a, b) => b[1] - a[1])
    .map(([id]) => id);
  return { all: [...new Set([...mentioned.keys(), ...known])], newsOnly };
}
