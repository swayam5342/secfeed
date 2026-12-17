import type { CveDetail, EpssScore } from "./types";
import { truncate } from "./rss";
import { USER_AGENT } from "./config";

const NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0";
const EPSS = "https://api.first.org/data/v1/epss";

/** NVD wants ISO-8601 without the trailing Z; times are read as UTC. */
const nvdDate = (d: Date) => d.toISOString().replace("Z", "");

interface NvdMetric {
  cvssData?: { baseScore?: number; baseSeverity?: string };
  baseSeverity?: string;
  type?: string;
}
interface NvdCve {
  id: string;
  published?: string;
  descriptions?: { lang: string; value: string }[];
  metrics?: Record<string, NvdMetric[] | undefined>;
  cisaExploitAdd?: string;
  cisaActionDue?: string;
  cisaRequiredAction?: string;
  cisaVulnerabilityName?: string;
}
interface NvdResponse {
  vulnerabilities?: { cve: NvdCve }[];
}

function pickCvss(metrics: NvdCve["metrics"]): { cvss?: number; severity?: string } {
  if (!metrics) return {};
  // Prefer the newest CVSS version; prefer the NVD ("Primary") score within it.
  for (const key of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const list = metrics[key];
    if (!list?.length) continue;
    const m = list.find((x) => x.type === "Primary") ?? list[0];
    const score = m.cvssData?.baseScore;
    if (typeof score === "number") {
      return { cvss: score, severity: (m.cvssData?.baseSeverity ?? m.baseSeverity)?.toUpperCase() };
    }
  }
  return {};
}

export function compact(c: NvdCve, descriptionMax: number): CveDetail {
  const desc = c.descriptions?.find((d) => d.lang === "en")?.value;
  return {
    id: c.id,
    description: desc ? truncate(desc.replace(/\s+/g, " ").trim(), descriptionMax) : undefined,
    published: c.published ? new Date(c.published + (c.published.endsWith("Z") ? "" : "Z")).toISOString() : undefined,
    ...pickCvss(c.metrics),
    kev: c.cisaExploitAdd
      ? {
          added: c.cisaExploitAdd,
          name: c.cisaVulnerabilityName,
          action: c.cisaRequiredAction,
          due: c.cisaActionDue,
        }
      : undefined,
  };
}

async function nvdGet(params: Record<string, string>, apiKey?: string): Promise<NvdCve[]> {
  const url = `${NVD}?${new URLSearchParams(params)}`;
  const headers: Record<string, string> = { "User-Agent": USER_AGENT };
  if (apiKey) headers.apiKey = apiKey;
  const res = await fetch(url, { headers, signal: AbortSignal.timeout(20_000) });
  if (!res.ok) throw new Error(`NVD ${res.status} ${res.headers.get("message") ?? ""}`.trim());
  const body = (await res.json()) as NvdResponse;
  return (body.vulnerabilities ?? []).map((v) => v.cve);
}

/** CVEs added to CISA KEV in the last `days` days (NVD's kevStartDate filter). */
export async function fetchKev(days: number, descMax: number, apiKey?: string): Promise<CveDetail[]> {
  const end = new Date();
  const start = new Date(end.getTime() - days * 86_400_000);
  const list = await nvdGet({ kevStartDate: nvdDate(start), kevEndDate: nvdDate(end) }, apiKey);
  return list.map((c) => compact(c, descMax));
}

/** Newly published CVEs rated CRITICAL. */
export async function fetchCritical(days: number, max: number, descMax: number, apiKey?: string): Promise<CveDetail[]> {
  const end = new Date();
  const start = new Date(end.getTime() - days * 86_400_000);
  const list = await nvdGet(
    {
      pubStartDate: nvdDate(start),
      pubEndDate: nvdDate(end),
      cvssV3Severity: "CRITICAL",
      resultsPerPage: String(max),
    },
    apiKey,
  );
  return list.map((c) => compact(c, descMax));
}

export async function fetchOne(id: string, descMax: number, apiKey?: string): Promise<CveDetail | undefined> {
  const list = await nvdGet({ cveId: id }, apiKey);
  return list[0] ? compact(list[0], descMax) : undefined;
}

/** EPSS for many CVEs in one request (the cve parameter is capped at 2000 chars). */
export async function fetchEpss(ids: string[]): Promise<Record<string, EpssScore>> {
  const out: Record<string, EpssScore> = {};
  const batch: string[] = [];
  let len = 0;
  for (const id of ids) {
    if (len + id.length + 1 > 1900) break;
    batch.push(id);
    len += id.length + 1;
  }
  if (!batch.length) return out;
  const url = `${EPSS}?cve=${batch.join(",")}&limit=${batch.length}`;
  const res = await fetch(url, { headers: { "User-Agent": USER_AGENT }, signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`EPSS ${res.status}`);
  const body = (await res.json()) as { data?: { cve: string; epss: string; percentile: string }[] };
  for (const d of body.data ?? []) {
    out[d.cve.toUpperCase()] = { epss: Number(d.epss), percentile: Number(d.percentile) };
  }
  return out;
}
