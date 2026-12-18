import assert from "node:assert/strict";
import { test } from "node:test";
import { MAX_INLINE_IMAGE_BYTES, inlineCidImages, inlineRemoteImages, sanitizeMailCss, sanitizeMailHtml } from "../mail-html.js";
import { parseMessageSource } from "../imap.js";

test("sanitizeMailHtml strips scripts, event handlers and dangerous URLs but keeps mail layout", () => {
  const dirty = [
    '<div onclick="steal()">',
    "<script>alert(1)</script>",
    '<iframe src="https://evil.example"></iframe>',
    '<form action="https://evil.example"><input value="x"><button>go</button></form>',
    '<p style="color: #333; font-size: 14px">Hello</p>',
    '<a href="javascript:alert(1)">bad</a>',
    '<a href="https://example.com/path" target="_self">good</a>',
    '<img src="https://cdn.example.com/a.png" alt="A" onerror="alert(1)">',
    '<span style="width: expression(alert(1)); color: red">styled</span>',
    '<table><tr><td colspan="2" style="background-color: #e4f1ec">cell</td></tr></table>',
    "</div>"
  ].join("");
  const clean = sanitizeMailHtml(dirty);
  assert.doesNotMatch(clean, /<script|<iframe|<form|<input|<button|onclick|onerror|javascript:|expression/);
  assert.match(clean, /color:\s*#333/);
  assert.match(clean, /font-size:\s*14px/);
  assert.match(clean, /background-color:\s*#e4f1ec/);
  assert.match(clean, /href="https:\/\/example\.com\/path"/);
  assert.match(clean, /target="_blank"/);
  assert.match(clean, /rel="noopener noreferrer"/);
  assert.match(clean, /<img src="https:\/\/cdn\.example\.com\/a\.png" alt="A" ?\/?>/);
  assert.match(clean, /colspan="2"/);
  assert.match(clean, /color:\s*red/);
  assert.equal(sanitizeMailHtml(""), "");
  assert.equal(sanitizeMailHtml(undefined), "");
});

test("inlineCidImages swaps cid references for data URIs and skips oversize or unmatched ones", () => {
  const png = Buffer.from("fake-png");
  const html = '<p><img src="cid:logo"></p><img src=\'cid:big\'><img src="cid:missing"><img src="cid:doc">';
  const out = inlineCidImages(html, [
    { contentId: "<logo>", contentType: "image/png", content: png },
    { contentId: "big", contentType: "image/png", content: Buffer.alloc(MAX_INLINE_IMAGE_BYTES + 1) },
    { contentId: "doc", contentType: "application/pdf", content: Buffer.from("x") }
  ]);
  assert.ok(out.includes(`src="data:image/png;base64,${png.toString("base64")}"`));
  assert.ok(out.includes("cid:big"));
  assert.ok(out.includes("cid:missing"));
  assert.ok(out.includes("cid:doc"));
  assert.equal(inlineCidImages("", []), "");
  assert.equal(inlineCidImages('<img src="cid:x">', []), '<img src="cid:x">');
});

test("sanitizeMailCss strips @import/@charset and script-ish constructs but keeps normal rules", () => {
  const css = [
    '@import url("https://evil.example/track.css");',
    '@charset "utf-8";',
    "<!-- .old { margin: 0; } -->",
    ".title { color: #123456; font-size: 20px; }",
    ".bg { background-image: url(https://cdn.example.com/bg.png); }",
    ".track { background-image: url(javascript:alert(1)); }",
    ".legacy { width: expression(alert(1)); behavior: url(x.htc); -moz-binding: url(y.xml#xss); }",
    "@media (max-width: 600px) { .title { font-size: 16px; } }",
    "a:hover { text-decoration: underline; }"
  ].join("\n");
  const clean = sanitizeMailCss(css);
  assert.doesNotMatch(clean, /@import|@charset|javascript:|expression|behavior|-moz-binding|<!--|-->/);
  assert.match(clean, /\.title \{ color: #123456; font-size: 20px; \}/);
  assert.match(clean, /url\(https:\/\/cdn\.example\.com\/bg\.png\)/);
  assert.match(clean, /@media \(max-width: 600px\) \{ \.title \{ font-size: 16px; \} \}/);
  assert.match(clean, /a:hover \{ text-decoration: underline; \}/);
  assert.equal(sanitizeMailCss(""), "");
  assert.equal(sanitizeMailCss(undefined), "");
});

test("sanitizeMailCss removes @import whose quoted URL contains semicolons without leaving fragments", () => {
  // Google Fonts 的 @import URL 里带分号（wght@400;500;700），按分号截断会留下
  // "500;700&display=swap..." 残片，污染紧随其后的第一条规则。
  const css = '@import url("https://fonts.googleapis.com/css2?family=Google+Sans+Flex:wght@400;500;700&display=swap");\nhtml { background: #FBF7EF; }';
  const clean = sanitizeMailCss(css);
  assert.doesNotMatch(clean, /@import|fonts\.googleapis|display=swap/);
  assert.match(clean, /html \{ background: #FBF7EF; \}/);
});

test("sanitizeMailCss blocks </style> breakouts", () => {
  const css = '.x { color: red; }</style><script>alert(1)</script><style>.y { color: blue; }</STYLE >';
  const clean = sanitizeMailCss(css);
  assert.ok(!/<\/style/i.test(clean), "cleaned CSS must never contain </style");
  assert.match(clean, /color: red/);
  assert.match(clean, /color: blue/);
});

test("sanitizeMailHtml reinjects sanitized style blocks ahead of the cleaned body", () => {
  const html = '<html><head><style>@import "https://evil.example/x.css"; .promo { color: #c00; }</style></head>' +
    '<body><p class="promo">Sale</p><script>alert(1)</script></body></html>';
  const clean = sanitizeMailHtml(html);
  assert.ok(clean.startsWith("<style>"), "sanitized style block should lead the bodyHtml");
  assert.match(clean, /\.promo \{ color: #c00; \}/);
  assert.doesNotMatch(clean, /@import|<script/);
  assert.match(clean, /<p class="promo">Sale<\/p>/);
  // 没有 style 块的邮件不凭空多出 <style>
  assert.doesNotMatch(sanitizeMailHtml("<p>plain</p>"), /<style/);
});

test("inlineRemoteImages inlines fetched images and keeps originals on failure or oversize", async () => {
  const good = `data:image/png;base64,${Buffer.from("png").toString("base64")}`;
  const html = '<img src="https://cdn.example.com/a.png">' +
    '<img src="https://cdn.example.com/b.png">' +
    '<img src="https://cdn.example.com/c.png">' +
    '<img src="https://cdn.example.com/d.png?x=1&amp;y=2">' +
    '<img src="cid:keep"><img src="data:image/gif;base64,R0lGOD">';
  const calls = [];
  const fetchImage = async (url) => {
    calls.push(url);
    if (url.endsWith("/a.png")) return good;
    if (url.endsWith("/b.png")) return null; // 抓取失败
    if (url.endsWith("/c.png")) return `data:image/png;base64,${"A".repeat(400)}`; // 超过 maxBytes 对应的长度上限
    if (url.includes("/d.png")) return good;
    return null;
  };
  const out = await inlineRemoteImages(html, fetchImage, { maxBytes: 100 });
  assert.ok(out.includes(`src="${good}"`), "fetched image should be inlined");
  assert.ok(out.includes('src="https://cdn.example.com/b.png"'), "failed fetch keeps original src");
  assert.ok(out.includes('src="https://cdn.example.com/c.png"'), "oversize image keeps original src");
  assert.ok(out.includes('src="cid:keep"'), "cid references stay untouched");
  assert.ok(out.includes('src="data:image/gif;base64,R0lGOD"'), "existing data URIs stay untouched");
  // &amp; 在抓取前要还原成 &，且同一 URL 只抓一次
  assert.ok(calls.includes("https://cdn.example.com/d.png?x=1&y=2"));
  const dup = '<img src="https://cdn.example.com/a.png"><img src="https://cdn.example.com/a.png">';
  calls.length = 0;
  await inlineRemoteImages(dup, fetchImage);
  assert.deepEqual(calls, ["https://cdn.example.com/a.png"]);
  // maxImages 只处理前 N 个不同 URL
  calls.length = 0;
  const two = '<img src="https://cdn.example.com/a.png"><img src="https://cdn.example.com/b.png">';
  const limited = await inlineRemoteImages(two, fetchImage, { maxImages: 1 });
  assert.deepEqual(calls, ["https://cdn.example.com/a.png"]);
  assert.ok(limited.includes('src="https://cdn.example.com/b.png"'));
  // 没有远程图时原样返回，fetchImage 不被调用
  calls.length = 0;
  assert.equal(await inlineRemoteImages("<p>no images</p>", fetchImage), "<p>no images</p>");
  assert.deepEqual(calls, []);
});

test("parseMessageSource exposes html and inline attachments for the detail view", async () => {
  const pngBase64 = Buffer.from("fake-png").toString("base64");
  const eml = [
    "From: Svc <svc@example.com>",
    "Subject: Picture mail",
    "Date: Mon, 16 Nov 2026 08:00:00 +0800",
    "MIME-Version: 1.0",
    'Content-Type: multipart/related; boundary="r1"',
    "",
    "--r1",
    "Content-Type: text/html; charset=utf-8",
    "",
    '<p>See <img src="cid:logo1" alt="logo"></p>',
    "--r1",
    "Content-Type: image/png",
    "Content-Transfer-Encoding: base64",
    "Content-ID: <logo1>",
    'Content-Disposition: inline; filename="logo.png"',
    "",
    pngBase64,
    "--r1--",
    ""
  ].join("\r\n");
  const parsed = await parseMessageSource(Buffer.from(eml));
  // mailparser 会先把 related 内嵌图的 cid 引用换成 data URI，inlineCidImages 再兜底未被替换的引用
  assert.ok(parsed.html.includes(`src="data:image/png;base64,${pngBase64}"`));
  const image = parsed.attachments.find((attachment) => String(attachment.contentId || "").includes("logo1"));
  assert.ok(image, "inline image attachment should be parsed");
  assert.equal(image.contentType, "image/png");
  const bodyHtml = sanitizeMailHtml(inlineCidImages(parsed.html, parsed.attachments));
  assert.ok(bodyHtml.includes(`src="data:image/png;base64,${pngBase64}"`));
  assert.doesNotMatch(bodyHtml, /cid:/);
});
