import sanitizeHtml from "sanitize-html";

// 邮件正文 HTML 的服务端处理：纯文本回退、cid/远程图片内嵌、展示前清洗（含邮件自带 CSS）。
// 除 fetchRemoteImage（真实抓取 + 模块级缓存）外都是纯函数或注入抓取的纯逻辑，
// 供 Graph / IMAP 两个通道与详情接口共用，也便于单测。

export function htmlToText(html) {
  return String(html)
    .replace(/<(script|style)[\s\S]*?<\/\1>/gi, " ")
    .replace(/<br\s*\/?>/gi, "\n")
    .replace(/<\/(p|div|tr|li|h\d)>/gi, "\n")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&#0?39;|&apos;/gi, "'")
    .replace(/[ \t]+/g, " ")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export const MAX_INLINE_IMAGE_BYTES = 2 * 1024 * 1024;

// 把正文里的 cid: 引用替换成 data URI，让内嵌图片无需额外请求即可显示。
// attachments: [{ contentId | cid, contentType, content(Buffer) }]。
// 只处理 image/* 且不超过 maxBytes 的附件；匹配不到或超限的引用原样保留（前端显示不出，但不报错）。
export function inlineCidImages(html, attachments = [], maxBytes = MAX_INLINE_IMAGE_BYTES) {
  if (!html || !Array.isArray(attachments) || !attachments.length) return html || "";
  const byCid = new Map();
  for (const attachment of attachments) {
    const cid = String(attachment?.contentId || attachment?.cid || "").replace(/^<|>$/g, "").trim();
    if (!cid || byCid.has(cid)) continue;
    const contentType = String(attachment?.contentType || "").toLowerCase();
    const content = attachment?.content;
    if (!contentType.startsWith("image/") || !Buffer.isBuffer(content) || content.length > maxBytes) continue;
    byCid.set(cid, `data:${contentType};base64,${content.toString("base64")}`);
  }
  if (!byCid.size) return html;
  return String(html).replace(
    /(\bsrc\s*=\s*)(?:"cid:([^"]*)"|'cid:([^']*)'|cid:([^\s>]+))/gi,
    (match, prefix, doubleQuoted, singleQuoted, bare) => {
      const uri = byCid.get(doubleQuoted ?? singleQuoted ?? bare ?? "");
      return uri ? `${prefix}"${uri}"` : match;
    });
}

// style 属性的过滤：只放行邮件排版常用属性，值用一条「无危险痕迹」的正则兜底
//（拦 expression / javascript: / vbscript: / -moz-binding / behavior）。
// 注意 sanitize-html 对 style 里的 url() 不做任何过滤，全靠这里的正则与前端 iframe 沙箱兜底。
const safeStyleValue = [/^(?!.*(?:expression\s*\(|javascript\s*:|vbscript\s*:|-moz-binding|behavior\s*:))[^\x00-\x1f\x7f]+$/i];
const styleProperties = [
  "color", "background", "background-color", "background-image", "background-repeat",
  "background-position", "background-size", "font", "font-family", "font-size", "font-weight",
  "font-style", "line-height", "letter-spacing", "text-align", "text-decoration", "text-indent",
  "text-transform", "vertical-align", "white-space", "word-break", "overflow-wrap",
  "width", "min-width", "max-width", "height", "min-height", "max-height",
  "margin", "margin-top", "margin-right", "margin-bottom", "margin-left",
  "padding", "padding-top", "padding-right", "padding-bottom", "padding-left",
  "border", "border-top", "border-right", "border-bottom", "border-left",
  "border-width", "border-style", "border-color", "border-collapse", "border-spacing", "border-radius",
  "display", "visibility", "float", "clear", "position", "top", "right", "bottom", "left",
  "opacity", "list-style", "list-style-type"
];
const allowedStyles = { "*": Object.fromEntries(styleProperties.map((name) => [name, safeStyleValue])) };

const mailSanitizeOptions = {
  // 注意：sanitize-html 2.18 的默认 allowedTags 不含 img，必须显式补上，否则图片会被整标签剥掉。
  allowedTags: sanitizeHtml.defaults.allowedTags.concat([
    "img", "center", "font", "strike", "big", "tt", "ins", "del", "dir"
  ]),
  allowedAttributes: {
    "*": ["style", "class", "align", "valign", "bgcolor", "background", "width", "height", "border", "id"],
    a: ["href", "target", "rel", "title", "name"],
    img: ["src", "srcset", "alt", "title", "hspace", "vspace"],
    table: ["cellpadding", "cellspacing", "summary"],
    td: ["colspan", "rowspan", "nowrap"],
    th: ["colspan", "rowspan", "nowrap"],
    col: ["span"],
    colgroup: ["span"],
    font: ["color", "face", "size"],
    ol: ["type", "start"],
    ul: ["type"],
    li: ["type", "value"],
    blockquote: ["cite"]
  },
  allowedStyles,
  allowedSchemes: ["http", "https", "mailto", "tel", "relative"],
  allowedSchemesByTag: {
    img: ["http", "https", "data", "cid", "relative"],
    a: ["http", "https", "mailto", "tel", "relative"]
  },
  transformTags: {
    // 链接一律新标签打开并断开 opener，与前端注入的 <base target="_blank"> 双保险。
    a: sanitizeHtml.simpleTransform("a", { target: "_blank", rel: "noopener noreferrer" })
  }
};

// 邮件自带 <style> 的清洗。sanitize-html 会把 <style> 整块剥掉，邮件靠 class 排版的样式全丢、
// 版式就散了，所以 sanitizeMailHtml 先把 style 块抽出来单独清洗、再拼回正文最前面。
// 清洗底线：结果里绝不能再出现 "</style"（防止逃逸出 style 元素、把 CSS 文本变成可注入的 HTML）；
// 其次去掉 @import/@charset、脚本型构造，以及 url() 里非 http(s)/data:image 的引用。
// 作用域取舍：不给选择器加前缀——bodyHtml 只经 srcdoc 注入沙箱 iframe，邮件 CSS 里的
// body/* 等选择器只作用于 iframe 内部文档，影响不到外层页面。
// 删除 @import / @charset 整条语句：逐字扫描，跳过引号与括号内的分号。
// 不能用 [^;]* 正则：Google Fonts 的 @import url("...wght@400;500;700...") 里
// URL 本身带分号，正则会在 URL 中间截断，留下残片污染紧随其后的第一条规则。
function stripAtStatements(css, keyword) {
  const pattern = new RegExp(keyword + "\\b", "gi");
  let out = "";
  let last = 0;
  let match;
  while ((match = pattern.exec(css)) !== null) {
    out += css.slice(last, match.index);
    let i = match.index + match[0].length;
    let quote = "";
    let depth = 0;
    while (i < css.length) {
      const ch = css[i];
      if (quote) {
        if (ch === "\\") i += 1;
        else if (ch === quote) quote = "";
      } else if (ch === '"' || ch === "'") quote = ch;
      else if (ch === "(") depth += 1;
      else if (ch === ")") depth = Math.max(0, depth - 1);
      else if (ch === ";" && depth === 0) { i += 1; break; }
      i += 1;
    }
    last = i;
    pattern.lastIndex = i;
  }
  out += css.slice(last);
  return out;
}

export function sanitizeMailCss(css) {
  if (typeof css !== "string" || !css) return "";
  let out = css;
  // HTML 注释包裹（老式邮件常用 <!-- --> 藏样式，注释标记本身一并去掉）
  out = out.replace(/<!--/g, "").replace(/-->/g, "");
  // 先堵 </style 逃逸：完整结束标签、残片、带空白的变体都处理掉；混入的 <style 开标签一并剥掉
  out = out.replace(/<\s*\/\s*style\b[^>]*>?/gi, "");
  out = out.replace(/<style\b[^>]*>?/gi, "");
  out = out.replace(/<\/style/gi, "");
  // @import（外部样式引入）与 @charset（在 style 元素内无意义）整条语句去掉
  out = stripAtStatements(out, "@import");
  out = stripAtStatements(out, "@charset");
  // url() 引用白名单：只留 http(s) 与 data:image，其余（javascript:/file:/相对追踪等）清空
  out = out.replace(/url\(\s*(?:"([^"]*)"|'([^']*)'|([^)]*))\)/gi, (match, doubleQuoted, singleQuoted, bare) => {
    const target = (doubleQuoted ?? singleQuoted ?? bare ?? "").trim();
    return /^(?:https?:\/\/|data:image\/)/i.test(target) ? match : "url()";
  });
  // 脚本型构造：expression()、javascript:/vbscript:、behavior 与 -moz-binding 声明
  out = out.replace(/expression\s*\([^)]*\)/gi, "");
  out = out.replace(/javascript\s*:/gi, "");
  out = out.replace(/vbscript\s*:/gi, "");
  out = out.replace(/-moz-binding\s*:[^;}]*;?/gi, "");
  out = out.replace(/\bbehavior\s*:[^;}]*;?/gi, "");
  // 最终兜底：任何 "<" + 可选空白 + "/style" 的开头都拆掉，保证不出现 "</style"
  out = out.replace(/<(?=\s*\/\s*style)/gi, "");
  out = out.replace(/<\/style/gi, "");
  return out;
}

// 清洗邮件 HTML：剥掉 script/iframe/form 等可执行或交互标签、on* 事件属性、
// javascript: 等危险协议；保留排版、表格、图片与链接。邮件自带的 <style> 块先抽出、
// 经 sanitizeMailCss 清洗后拼回最前面（srcdoc 里 style 放在正文前部即可生效）。
// 非字符串输入返回空串。
export function sanitizeMailHtml(html) {
  if (typeof html !== "string" || !html) return "";
  const styleBlocks = [];
  const withoutStyles = html.replace(/<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi, (match, css) => {
    const clean = sanitizeMailCss(css).trim();
    if (clean) styleBlocks.push(clean);
    return "";
  });
  const cleaned = sanitizeHtml(withoutStyles, mailSanitizeOptions);
  if (!styleBlocks.length) return cleaned;
  return styleBlocks.map((css) => `<style>${css}</style>`).join("") + cleaned;
}

// 把正文里的远程图片（img 的 src 为 http/https）抓回内嵌成 data URI，与 cid 内嵌图一个待遇：
// 用户浏览器直连某些图床会被线路或 Referer 策略挡住，改由服务器代抓后就不再依赖浏览器直连。
// 抓取动作由调用方注入 fetchImage(url) -> Promise<data URI | null>，替换逻辑保持纯粹、便于单测 stub。
// 只处理前 maxImages 个不同 URL（重复 URL 只抓一次）；抓取失败、超限、返回的不是 data:image 的
// 一律保留原 src，不报错。只动 img 的 http(s) src，cid:/data: 等其他引用原样保留。
export async function inlineRemoteImages(html, fetchImage, { maxImages = 10, maxBytes = MAX_INLINE_IMAGE_BYTES } = {}) {
  if (!html || typeof fetchImage !== "function") return html || "";
  const source = String(html);
  const srcPattern = /(\bsrc\s*=\s*)(?:"(https?:[^"]*)"|'(https?:[^']*)'|(https?:[^\s>]+))/gi;
  const queue = [];
  const seen = new Set();
  let match;
  while ((match = srcPattern.exec(source)) !== null && queue.length < maxImages) {
    const url = (match[2] ?? match[3] ?? match[4] ?? "").replace(/&amp;/gi, "&");
    if (!url || seen.has(url)) continue;
    seen.add(url);
    queue.push(url);
  }
  if (!queue.length) return source;
  // data URI 长度上限按 base64 膨胀（4/3）估算，超限视为抓回的图片过大，跳过不替换
  const maxUriLength = Math.ceil(maxBytes * 4 / 3) + 128;
  const fetched = await Promise.all(queue.map(async (url) => {
    try {
      const uri = await fetchImage(url);
      if (typeof uri !== "string" || !uri.startsWith("data:image/") || uri.length > maxUriLength) return null;
      return [url, uri];
    } catch {
      return null;
    }
  }));
  const byUrl = new Map(fetched.filter(Boolean));
  if (!byUrl.size) return source;
  return source.replace(/(\bsrc\s*=\s*)(?:"(https?:[^"]*)"|'(https?:[^']*)'|(https?:[^\s>]+))/gi,
    (whole, prefix, doubleQuoted, singleQuoted, bare) => {
      const url = (doubleQuoted ?? singleQuoted ?? bare ?? "").replace(/&amp;/gi, "&");
      const uri = byUrl.get(url);
      return uri ? `${prefix}"${uri}"` : whole;
    });
}

// 远程图片代抓的服务端实现：普通 UA、约 6 秒超时；只接受 image/*，
// content-length 与实际字节双重限长（≤ MAX_INLINE_IMAGE_BYTES）。任何失败都返回 null。
// 按 URL 做模块级内存缓存（TTL 1 小时、上限 200 条，满了淘汰最早一条）：
// 同一封邮件反复打开、多封邮件共用同一张图（签名档/logo）时不重复抓。
const remoteImageCache = new Map();
const REMOTE_IMAGE_CACHE_LIMIT = 200;
const REMOTE_IMAGE_CACHE_TTL = 60 * 60 * 1000;
const REMOTE_IMAGE_TIMEOUT_MS = 6000;

export async function fetchRemoteImage(url) {
  const hit = remoteImageCache.get(url);
  if (hit) {
    if (hit.expiresAt > Date.now()) return hit.uri;
    remoteImageCache.delete(url);
  }
  let response;
  try {
    response = await fetch(url, {
      redirect: "follow",
      signal: AbortSignal.timeout(REMOTE_IMAGE_TIMEOUT_MS),
      headers: {
        // 不要伪装完整 Chrome UA：Kaggle 等站点的机器人墙见到浏览器 UA 反而
        // 返回 HTML 挑战页（200 text/html），诚实 UA 才能拿到图片本体（已实测）。
        "User-Agent": "GetMail/1.0 (image inliner)",
        Accept: "image/avif,image/webp,image/png,image/jpeg,image/gif,image/*,*/*;q=0.8"
      }
    });
  } catch {
    return null;
  }
  if (!response.ok) return null;
  const contentType = String(response.headers.get("content-type") || "").split(";")[0].trim().toLowerCase();
  if (!contentType.startsWith("image/")) return null;
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > MAX_INLINE_IMAGE_BYTES) return null;
  let bytes;
  try {
    bytes = Buffer.from(await response.arrayBuffer());
  } catch {
    return null;
  }
  if (!bytes.length || bytes.length > MAX_INLINE_IMAGE_BYTES) return null;
  const uri = `data:${contentType};base64,${bytes.toString("base64")}`;
  if (remoteImageCache.size >= REMOTE_IMAGE_CACHE_LIMIT) {
    remoteImageCache.delete(remoteImageCache.keys().next().value);
  }
  remoteImageCache.set(url, { uri, expiresAt: Date.now() + REMOTE_IMAGE_CACHE_TTL });
  return uri;
}
