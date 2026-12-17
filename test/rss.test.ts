import { test } from "node:test";
import assert from "node:assert/strict";
import { parseFeed, extractCves, toText, stripFooter } from "../src/rss.ts";

const RSS = `<?xml version="1.0"?><rss version="2.0"><channel><title>Site</title><link>https://x.test/</link>
<item><title><![CDATA[Ivanti patches exploited flaw (CVE-2026-1234)]]></title>
<link>https://x.test/a?utm_source=rss</link>
<pubDate>Wed, 16 Dec 2026 10:00:00 +0000</pubDate>
<description>&lt;p&gt;Attackers abuse &lt;b&gt;cve-2026-5678&lt;/b&gt; &amp;amp; more.&lt;/p&gt;</description></item>
<item><title>No link item</title></item>
<item><title>Second &amp; last</title><link>https://x.test/b</link><guid>b</guid></item>
</channel></rss>`;

const ATOM = `<feed xmlns="http://www.w3.org/2005/Atom"><title>Blog</title>
<link rel="self" href="https://blog.test/feed"/>
<entry><title type="html">Zero-day in &lt;Chrome&gt;</title>
<link rel="replies" href="https://blog.test/c"/><link rel="alternate" type="text/html" href="https://blog.test/post?a=1&amp;b=2"/>
<published>2026-12-15T08:00:00.000-08:00</published>
<content type="html">&lt;div&gt;Details on CVE-2026-0001.&lt;/div&gt;</content></entry></feed>`;

test("parses RSS items, decodes entities, finds CVEs in description", () => {
  const items = parseFeed(RSS, 20, 280);
  assert.equal(items.length, 2);
  assert.equal(items[0].title, "Ivanti patches exploited flaw (CVE-2026-1234)");
  assert.equal(items[0].published, "2026-12-16T10:00:00.000Z");
  assert.equal(items[0].summary, "Attackers abuse cve-2026-5678 & more.");
  assert.deepEqual(items[0].cves, ["CVE-2026-1234", "CVE-2026-5678"]);
  assert.equal(items[1].title, "Second & last");
});

test("parses Atom entries and picks the alternate link", () => {
  const [e] = parseFeed(ATOM, 20, 280);
  assert.equal(e.title, "Zero-day in <Chrome>");
  assert.equal(e.url, "https://blog.test/post?a=1&b=2");
  assert.equal(e.published, "2026-12-15T16:00:00.000Z");
  assert.deepEqual(e.cves, ["CVE-2026-0001"]);
});

test("respects maxItems and truncates summaries", () => {
  const long = `<rss><channel>${Array.from({ length: 30 }, (_, i) =>
    `<item><title>T${i}</title><link>https://x.test/${i}</link><description>${"word ".repeat(200)}</description></item>`).join("")}</channel></rss>`;
  const items = parseFeed(long, 5, 50);
  assert.equal(items.length, 5);
  assert.ok(items[0].summary!.length <= 51);
  assert.ok(items[0].summary!.endsWith("…"));
});

test("strips WordPress footers and read-more stubs", () => {
  assert.equal(stripFooter("Patch now. The post Ivanti Fixes Bug appeared first on SecurityWeek ."), "Patch now.");
  assert.equal(stripFooter("Attackers abuse it […] The post A appeared first on Unit 42."), "Attackers abuse it");
  assert.equal(stripFooter("Body text [...]"), "Body text");
  assert.equal(stripFooter("Body text Continue reading…"), "Body text");
  assert.equal(stripFooter("Body text Read more..."), "Body text");
  assert.equal(stripFooter("Read more about this bug."), "Read more about this bug.");
  const xml = `<rss><channel><item><title>T</title><link>https://x.test/a</link><description>&lt;p&gt;Summary [&amp;#8230;]&lt;/p&gt;&lt;p&gt;The post T appeared first on SecurityWeek.&lt;/p&gt;</description></item></channel></rss>`;
  assert.equal(parseFeed(xml, 20, 280)[0].summary, "Summary");
});

test("helpers", () => {
  assert.deepEqual(extractCves("cve-2024-3400 and CVE-2024-3400, CVE-2021-44228"), ["CVE-2024-3400", "CVE-2021-44228"]);
  assert.equal(toText("<![CDATA[<script>x()</script>Hi &amp;amp; bye]]>"), "Hi & bye");
});
