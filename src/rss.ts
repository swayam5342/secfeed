/**
 * Small RSS 2.0 / Atom parser built on regexes. A full XML parser costs too much
 * CPU for the Workers Free 10 ms budget, and summaries are all we need.
 */
import type { Item } from "./types";

const NAMED: Record<string, string> = {
  amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ",
  ndash: "–", mdash: "—", lsquo: "‘", rsquo: "’", ldquo: "“", rdquo: "”", hellip: "…",
};

export function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e: string) => {
    if (e[0] === "#") {
      const cp = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(cp) && cp > 0 && cp < 0x110000 ? String.fromCodePoint(cp) : m;
    }
    return NAMED[e.toLowerCase()] ?? m;
  });
}

const unCdata = (s: string) => s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, "$1");

/** Element text -> plain text: CDATA, entities (twice, for escaped HTML), tags. */
export function toText(raw: string): string {
  let t = decodeEntities(unCdata(raw));
  t = t.replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ").replace(/<[^>]*>/g, " ");
  return decodeEntities(t).replace(/\s+/g, " ").trim();
}

/** Titles: drop real tags first, then decode, so "&lt;T&gt;" survives as "<T>". */
export function toTitle(raw: string): string {
  const t = unCdata(raw).replace(/<[^>]*>/g, " ");
  return decodeEntities(decodeEntities(t)).replace(/\s+/g, " ").trim();
}

const childRe = new Map<string, RegExp>();
function child(block: string, names: string[]): string | undefined {
  for (const n of names) {
    let re = childRe.get(n);
    if (!re) childRe.set(n, (re = new RegExp(`<${n}(?:\\s[^>]*)?>([\\s\\S]*?)</${n}>`, "i")));
    const m = re.exec(block);
    if (m && m[1].trim()) return m[1];
  }
  return undefined;
}

function attr(tag: string, name: string): string | undefined {
  const m = new RegExp(`\\s${name}\\s*=\\s*("([^"]*)"|'([^']*)')`, "i").exec(tag);
  return m ? (m[2] ?? m[3]) : undefined;
}

/** Atom: the entry's rel="alternate" link (or a link with no rel). */
function atomLink(block: string): string | undefined {
  for (const m of block.matchAll(/<link\b[^>]*>/gi)) {
    const href = attr(m[0], "href");
    const rel = attr(m[0], "rel");
    if (href && (!rel || rel === "alternate")) return decodeEntities(href);
  }
  return undefined;
}

export function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  const cut = s.slice(0, max);
  const sp = cut.lastIndexOf(" ");
  return (sp > max * 0.6 ? cut.slice(0, sp) : cut).trimEnd() + "…";
}

/** Drop WordPress "The post X appeared first on Y." footers and trailing "read more" stubs. */
export function stripFooter(s: string): string {
  return s
    .replace(/\s*The post .{1,300}? appeared first on .{1,120}?\.?\s*$/i, "")
    .replace(/\s*(?:\[(?:…|\.\.\.)\]|(?:Continue reading|Read more)\s*(?:…|\.\.\.))\s*$/i, "")
    .trim();
}

const CVE_RE =/CVE-\d{4}-\d{4,7}/gi;
export function extractCves(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(CVE_RE)) out.add(m[0].toUpperCase());
  return [...out];
}

function toIso(s?: string): string | undefined {
  if (!s) return undefined;
  const t = Date.parse(toText(s));
  return Number.isNaN(t) ? undefined : new Date(t).toISOString();
}

export function parseFeed(xml: string, maxItems: number, summaryMax: number): Item[] {
  const items: Item[] = [];
  const re = /<(item|entry)\b[^>]*>([\s\S]*?)<\/\1>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(xml)) && items.length < maxItems) {
    const block = m[2];
    const title = toTitle(child(block, ["title"]) ?? "");
    let url = m[1].toLowerCase() === "entry" ? atomLink(block) : undefined;
    url ??= child(block, ["link"]) ? toText(child(block, ["link"])!) : atomLink(block);
    url ??= child(block, ["guid"]) ? toText(child(block, ["guid"])!) : undefined;
    if (!title || !url || !/^https?:\/\//i.test(url)) continue;

    const rawSummary = child(block, ["description", "summary", "content:encoded", "content"]);
    // Only the start is shown, so don't strip HTML from a whole article body.
    const summary = rawSummary ? stripFooter(toText(rawSummary.slice(0, summaryMax * 12))) : "";
    const published = toIso(child(block, ["pubDate", "published", "dc:date", "updated"]));

    items.push({
      title,
      url: url.trim(),
      published,
      summary: summary ? truncate(summary, summaryMax) : undefined,
      // CVE IDs survive HTML escaping, so scan the raw text (cheap) in full.
      cves: extractCves(`${title} ${rawSummary ?? ""}`),
    });
  }
  return items;
}

/** Read at most `max` bytes of a response body, then stop the download. */
export async function readCapped(res: Response, max: number): Promise<string> {
  if (!res.body) return "";
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let out = "";
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    out += dec.decode(value, { stream: true });
    if (n >= max) {
      await reader.cancel().catch(() => {});
      break;
    }
  }
  return out + dec.decode();
}
