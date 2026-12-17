// Renders /api/feed.json as a front page. All feed text goes through
// textContent, and only http(s) links are used, so feed content can't inject markup.

const $ = (sel) => document.querySelector(sel);
const state = { feed: null, tab: "news", q: "", source: "", hasCve: false, allCves: false };

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") node.className = v;
    else if (k === "href") { if (/^https?:\/\//i.test(v)) node.href = v; }
    else node.setAttribute(k, v);
  }
  for (const c of children.flat()) if (c != null && c !== false) node.append(c);
  return node;
}

const ext = (href, cls, ...children) =>
  el("a", { href, class: cls, target: "_blank", rel: "noopener noreferrer" }, ...children);
const nvd = (id) => `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}`;

function ago(iso) {
  if (!iso) return "";
  const s = (Date.now() - Date.parse(iso)) / 1000;
  if (s < 90) return "just now";
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  if (s < 86400) return `${Math.round(s / 3600)} hours ago`.replace(/^1 hours/, "1 hour");
  const d = Math.round(s / 86400);
  return d === 1 ? "yesterday" : `${d} days ago`;
}

const stamp = (iso) => iso && el("time", { datetime: iso, title: new Date(iso).toLocaleString() }, ago(iso));

// ---------- stories ----------

function kicker(s) {
  return el("p", { class: "kicker" }, s.source, s.category === "advisory" && el("span", { class: "adv" }, "Advisory"));
}

function cveIds(ids) {
  return ids.length > 0 && el("p", { class: "cve-ids" }, ids.slice(0, 6).map((id) => ext(nvd(id), null, id)));
}

function also(s) {
  return s.alsoCoveredBy.length > 0 && el("p", { class: "also" }, "Also reported by ",
    s.alsoCoveredBy.flatMap((a, i) => [i ? (i === s.alsoCoveredBy.length - 1 ? " and " : ", ") : "", ext(a.url, null, a.source)]));
}

function storyItem(s, big) {
  return el("li", { class: `story${big ? " big" : ""}` },
    kicker(s),
    el("h3", {}, ext(s.url, null, s.title)),
    s.summary && el("p", { class: "excerpt" }, s.summary),
    el("p", { class: "byline" }, stamp(s.published)),
    also(s),
    cveIds(s.cves));
}

function renderLead(s) {
  const box = $("#lead");
  if (!s) { box.hidden = true; box.replaceChildren(); return; }
  box.hidden = false;
  box.replaceChildren(
    kicker(s),
    el("h2", {}, ext(s.url, null, s.title)),
    s.summary && el("p", { class: "deck" }, s.summary),
    el("p", { class: "byline" }, stamp(s.published)),
    also(s),
    cveIds(s.cves));
}

/** The lead is the most widely covered story of the last day, else the newest. */
function pickLead(list) {
  const day = Date.now() - 86_400_000;
  const recent = list.filter((s) => s.published && Date.parse(s.published) > day);
  const pool = recent.length ? recent : list;
  return [...pool].sort((a, b) =>
    b.alsoCoveredBy.length - a.alsoCoveredBy.length || b.cves.length - a.cves.length ||
    (b.published ?? "").localeCompare(a.published ?? ""))[0];
}

function renderStories() {
  const feed = state.feed;
  if (!feed) return;
  const q = state.q.trim().toLowerCase();
  const filtering = q || state.source || state.hasCve;
  const list = (state.tab === "news" ? feed.news : feed.vendor).filter((s) =>
    (!state.source || s.sourceId === state.source) &&
    (!state.hasCve || s.cves.length) &&
    (!q || `${s.title} ${s.summary ?? ""} ${s.source} ${s.cves.join(" ")}`.toLowerCase().includes(q)));

  // A lead story only on the unfiltered front page; search results stay in order.
  const lead = !filtering && state.tab === "news" ? pickLead(list) : null;
  renderLead(lead);
  const rest = list.filter((s) => s !== lead);
  $("#stories").replaceChildren(...rest.map((s, i) => storyItem(s, !filtering && i < 3)));
  $("#empty").hidden = list.length > 0;
}

// ---------- vulnerability report ----------

function facts(c) {
  const parts = [];
  if (c.cvss != null) parts.push(el("span", { class: c.cvss >= 9 ? "crit" : null }, el("b", {}, "CVSS "), String(c.cvss)));
  if (c.epss != null) parts.push(el("span", {}, el("b", {}, "EPSS "), `${(c.epss * 100).toFixed(1)}%`));
  if (c.kev?.due) parts.push(el("span", {}, el("b", {}, "Fix by "), c.kev.due));
  if (c.watchlist.length) parts.push(el("span", { class: "watch" }, `Watchlist: ${c.watchlist.join(", ")}`));
  return el("p", { class: "facts" },
    c.kev && el("span", { class: "flag" }, "EXPLOITED"),
    parts.flatMap((p, i) => (i ? [" · ", p] : [p])));
}

function renderCves(cves) {
  const box = $("#cves");
  const narrow = matchMedia("(max-width: 960px)").matches;
  const shown = narrow && !state.allCves ? cves.slice(0, 6) : cves;
  box.replaceChildren(...shown.map((c) => {
    const why = c.reasons.filter((r) => !/^(Exploited|EPSS|CVSS|Watchlist)/.test(r));
    return el("li", { class: `cve${c.kev ? " kev" : ""}` },
      el("div", {},
        el("div", { class: "cve-line" }, ext(nvd(c.id), "cve-id", c.id), el("span", { class: "cve-score", title: "priority score" }, `score ${c.score}`)),
        c.kev?.name && el("p", { class: "cve-name" }, c.kev.name),
        c.description && el("p", { class: "cve-desc" }, c.description),
        facts(c),
        why.length > 0 && el("p", { class: "cve-why" }, why.join("; ")),
        c.articles.length > 0 && el("ul", { class: "cve-refs" },
          c.articles.slice(0, 2).map((a) => el("li", {}, ext(a.url, null, a.title))))));
  }));
  if (!cves.length) box.append(el("li", { class: "empty" }, "Nothing above the bar right now."));
  if (shown.length < cves.length) {
    const more = el("button", { class: "tab", type: "button" }, `Show all ${cves.length}`);
    more.addEventListener("click", () => { state.allCves = true; renderCves(cves); });
    box.append(el("li", {}, more));
  }
}

function renderBulletin(cves) {
  const week = Date.now() - 7 * 86_400_000;
  const fresh = cves.filter((c) => c.kev && Date.parse(c.kev.added) > week).slice(0, 3);
  const box = $("#bulletin");
  box.hidden = fresh.length === 0;
  box.replaceChildren(el("strong", {}, "Bulletin"), "Newly confirmed as exploited: ",
    ...fresh.flatMap((c, i) => [i ? "; " : "", ext(nvd(c.id), null, c.kev.name || c.id)]), ".");
}

// ---------- chrome ----------

function renderSourceFilter() {
  const sel = $("#source");
  const wanted = state.tab === "news" ? ["news"] : ["vendor", "advisory"];
  const opts = state.feed.sources.filter((s) => wanted.includes(s.category));
  if (!opts.some((o) => o.id === state.source)) state.source = "";
  sel.replaceChildren(el("option", { value: "" }, "All sources"),
    ...opts.map((o) => { const op = el("option", { value: o.id }, o.name); op.selected = o.id === state.source; return op; }));
}

function renderMeta(feed) {
  $("#updated").textContent = `Updated ${ago(feed.generatedAt)}`;
  $("#counts").textContent = `${feed.news.length} stories · ${feed.vendor.length} vendor posts · ${feed.cves.length} CVEs`;
  $("#sources").replaceChildren(...feed.sources.map((s) =>
    el("li", { class: s.ok ? null : "down", title: s.ok ? `${s.items} items` : (s.error || "failing") }, s.name)));
}

async function load() {
  try {
    const res = await fetch("/api/feed.json", { headers: { Accept: "application/json" } });
    if (res.status === 503) { $("#updated").textContent = "First edition still at the press. Check back shortly."; return; }
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    state.feed = await res.json();
    renderBulletin(state.feed.cves);
    renderCves(state.feed.cves);
    renderSourceFilter();
    renderStories();
    renderMeta(state.feed);
  } catch (e) {
    $("#updated").textContent = `Couldn't load the feed (${e.message})`;
  }
}

$("#date").textContent = new Date().toLocaleDateString("en-US", { weekday: "long", year: "numeric", month: "long", day: "numeric" });

document.querySelectorAll("[data-tab]").forEach((btn) =>
  btn.addEventListener("click", () => {
    state.tab = btn.dataset.tab;
    document.querySelectorAll("[data-tab]").forEach((b) => b.setAttribute("aria-selected", String(b === btn)));
    if (state.feed) { renderSourceFilter(); renderStories(); }
  }));
$("#q").addEventListener("input", (e) => { state.q = e.target.value; renderStories(); });
$("#source").addEventListener("change", (e) => { state.source = e.target.value; renderStories(); });
$("#has-cve").addEventListener("change", (e) => { state.hasCve = e.target.checked; renderStories(); });

load();
setInterval(load, 10 * 60 * 1000);
