import type { FeedSource } from "./types";

/**
 * Feeds are split into batches. Each cron run handles ONE job, so a run never
 * fetches more than a handful of feeds. This keeps every invocation under the
 * Workers Free limits (10 ms CPU, 50 subrequests).
 *
 * Feed URLs move occasionally. /api/health shows which ones are failing.
 */
export const FEED_BATCHES: FeedSource[][] = [
  [
    { id: "thn", name: "The Hacker News", url: "https://feeds.feedburner.com/TheHackersNews", category: "news" },
    { id: "bleeping", name: "BleepingComputer", url: "https://www.bleepingcomputer.com/feed/", category: "news" },
    { id: "krebs", name: "Krebs on Security", url: "https://krebsonsecurity.com/feed/", category: "news" },
    { id: "securityweek", name: "SecurityWeek", url: "https://www.securityweek.com/feed/", category: "news" },
  ],
  [
    { id: "therecord", name: "The Record", url: "https://therecord.media/feed", category: "news" },
    { id: "darkreading", name: "Dark Reading", url: "https://www.darkreading.com/rss.xml", category: "news" },
    { id: "schneier", name: "Schneier on Security", url: "https://www.schneier.com/feed/atom/", category: "news" },
    { id: "sans-isc", name: "SANS ISC", url: "https://isc.sans.edu/rssfeed.xml", category: "news" },
  ],
  [
    { id: "msrc", name: "Microsoft MSRC", url: "https://msrc.microsoft.com/blog/feed", category: "vendor" },
    { id: "talos", name: "Cisco Talos", url: "https://blog.talosintelligence.com/rss/", category: "vendor" },
    { id: "unit42", name: "Unit 42", url: "https://unit42.paloaltonetworks.com/feed/", category: "vendor" },
    { id: "p0", name: "Google Project Zero", url: "https://googleprojectzero.blogspot.com/feeds/posts/default", category: "vendor" },
    { id: "cisa", name: "CISA Advisories", url: "https://www.cisa.gov/cybersecurity-advisories/all.xml", category: "advisory" },
  ],
];

/** Products you care about. A CVE whose text mentions one gets a score boost. */
export const WATCHLIST = [
  "linux kernel",
  "nginx",
  "openssh",
  "chrome",
  "chromium",
  "golang",
  "kubernetes",
  "docker",
  "postgresql",
  "redis",
  "fortinet",
  "ivanti",
  "palo alto",
  "citrix",
  "exchange",
  "windows",
  "android",
  "ios",
];

/**
 * One job per cron tick, chosen from the time so no cursor has to be stored.
 * With a 20-minute cron and 6 jobs, each job runs every 2 hours.
 */
export const JOBS = ["news:0", "news:1", "news:2", "kev", "critical", "enrich"] as const;
export type JobName = (typeof JOBS)[number];
export const CRON_INTERVAL_MIN = 20;

/** Must match wrangler.jsonc. Fetch jobs at :00/:20/:40, rebuilds 10 min later. */
export const CRON_JOBS = "0,20,40 * * * *";
export const CRON_REBUILD = "10,30,50 * * * *";

export const LIMITS = {
  itemsPerFeed: 20,
  feedByteCap: 400_000, // stop reading a feed after this many bytes
  kevWindowDays: 21, // KEV additions to look at
  criticalWindowDays: 2, // newly published critical CVEs to look at
  criticalMax: 60,
  nvdLookupsPerRun: 4, // details fetched for CVEs only seen in the news
  newsMaxAgeDays: 7,
  vendorMaxAgeDays: 30,
  newsMax: 150,
  vendorMax: 60,
  cvesMax: 20,
  cveMinScore: 25,
  descriptionMax: 400,
  summaryMax: 280,
};

export const USER_AGENT = "secfeed/1.0 (+https://swayam.li)";
