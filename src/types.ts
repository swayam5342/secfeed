export interface Env {
  KV: KVNamespace;
  ASSETS: Fetcher;
  /** Optional. Raises NVD rate limits. Set with `wrangler secret put NVD_API_KEY`. */
  NVD_API_KEY?: string;
  /** Optional. Enables POST /api/run for manual runs. `wrangler secret put ADMIN_TOKEN`. */
  ADMIN_TOKEN?: string;
  /** Public URL of the site, used in the RSS output. */
  SITE_URL?: string;
}

export type Category = "news" | "vendor" | "advisory";

export interface FeedSource {
  id: string;
  name: string;
  url: string;
  category: Category;
}

/** One article as stored after parsing a feed. */
export interface Item {
  title: string;
  url: string;
  published?: string; // ISO
  summary?: string;
  cves: string[];
}

export interface FeedState {
  checkedAt: string;
  ok: boolean;
  error?: string;
  etag?: string;
  lastModified?: string;
  items: Item[];
}

/** Value stored under news:<batch>. */
export interface NewsBatch {
  fetchedAt: string;
  feeds: Record<string, FeedState>;
}

export interface KevInfo {
  added: string;
  name?: string;
  action?: string;
  due?: string;
}

/** Compact CVE record kept in KV (never the full NVD blob). */
export interface CveDetail {
  id: string;
  description?: string;
  cvss?: number;
  severity?: string;
  published?: string;
  kev?: KevInfo;
}

export interface CveList {
  fetchedAt: string;
  ok: boolean;
  error?: string;
  records: CveDetail[];
}

export interface EpssScore {
  epss: number;
  percentile: number;
}

export interface Enrichment {
  fetchedAt: string;
  epss: Record<string, EpssScore>;
  details: Record<string, CveDetail>;
}

// ---------- output ----------

export interface Story {
  id: string;
  title: string;
  url: string;
  source: string;
  sourceId: string;
  category: Category;
  published?: string;
  summary?: string;
  cves: string[];
  alsoCoveredBy: { source: string; url: string }[];
}

export interface ScoredCve extends CveDetail {
  score: number;
  reasons: string[];
  epss?: number;
  percentile?: number;
  watchlist: string[];
  articles: { title: string; url: string; source: string }[];
}

export interface SourceStatus {
  id: string;
  name: string;
  category: Category;
  ok: boolean;
  error?: string;
  checkedAt?: string;
  items: number;
}

export interface Feed {
  generatedAt: string;
  cves: ScoredCve[];
  news: Story[];
  vendor: Story[];
  sources: SourceStatus[];
  jobs: Record<string, string | undefined>;
}
