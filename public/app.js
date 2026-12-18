import { parseImport, groupImportRows, normalizeEmail } from "./import-parser.js";
import { extractVerificationCode } from "./verification-code.js";

const byId = (id) => document.getElementById(id);
const workbench = byId("workbench");
const search = byId("search");
const accountList = byId("account-list");
const mailList = byId("mail-list");
const reader = byId("reader");
const status = byId("status");
const refresh = byId("refresh");
const authorize = byId("reauthorize");
const deviceAuthorize = byId("device-authorize");
const currentEmail = byId("current-email");
const credentialsForm = byId("credentials-form");
const tokenField = credentialsForm.elements.refreshToken;
for (const field of document.querySelectorAll('input[type="password"]')) {
  const label = field.labels[0];
  field.id ||= `${field.form.id}-${field.name}`;
  label.htmlFor = field.id;
  const wrapper = document.createElement("div");
  wrapper.className = "secret-input";
  label.after(wrapper);
  const toggle = document.createElement("button");
  toggle.className = "secret-toggle";
  toggle.type = "button";
  const icon = document.createElement("span");
  icon.className = "eye";
  icon.setAttribute("aria-hidden", "true");
  toggle.append(icon);
  wrapper.append(field, toggle);
  const fieldName = label.textContent.trim();
  function setVisibility(visible) {
    field.type = visible ? "text" : "password";
    const action = visible ? "隐藏" : "显示";
    toggle.setAttribute("aria-label", `${action}${fieldName}`);
    toggle.title = `${action}${fieldName}`;
    toggle.setAttribute("aria-pressed", String(visible));
  }
  setVisibility(false);
  toggle.addEventListener("click", () => setVisibility(field.type === "password"));
  field.form.addEventListener("reset", () => setVisibility(false));
}
const importInput = byId("import-text");
const delimiterMode = byId("delimiter-mode");
const customDelimiter = byId("custom-delimiter");
const folders = [...document.querySelectorAll("[data-folder]")];
const viewButtons = [...document.querySelectorAll(".mobile-nav [data-view]")];
const timeFormat = new Intl.DateTimeFormat("zh-CN", { dateStyle: "short", timeStyle: "short", timeZone: "Asia/Shanghai" });
let accounts = [];
let hasOAuth = false;
let account;
let folder = "inbox";
let messages = [];
let selectedMessage;
let mailRequest;
let messageRequest;
const mailCache = new Map();
const AUTO_REFRESH_MS = 30_000;
let autoRefreshTimer;
let credentialsId;
let savedCredentials;
let exportSelection;
let fileImport;
let importFileVersion = 0;
let importChoices = new Map();

function element(tag, text, className) {
  const node = document.createElement(tag);
  if (text) node.textContent = text;
  if (className) node.className = className;
  return node;
}

function formattedTime(value) {
  const time = new Date(value);
  return Number.isFinite(time.getTime()) ? timeFormat.format(time) : "";
}

function setView(view) {
  workbench.dataset.view = view;
  viewButtons.forEach((button) => button.setAttribute("aria-pressed", button.dataset.view === view));
}

function setStatus(message, problem = false) {
  status.textContent = message;
  status.classList.toggle("problem", problem);
}

function notice(message, problem = false) {
  const node = byId("notice");
  node.textContent = message;
  node.hidden = !message;
  node.classList.toggle("problem", problem);
}

async function api(path, { body, signal } = {}) {
  const response = await fetch(path, {
    signal,
    ...(body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : {})
  });
  const data = await response.json().catch(() => null);
  if (!response.ok || !data) {
    throw Object.assign(new Error(data?.error || "请求未完成，请重试。"), { status: response.status });
  }
  return data;
}

async function copyValue(text) {
  try {
    await navigator.clipboard.writeText(text);
    notice(`已复制 ${text}。`);
  } catch {
    notice(`复制失败，请手动复制：${text}`, true);
  }
}

function codeChip(code, label = `验证码 ${code}`) {
  const chip = element("span", label, "code-chip");
  chip.title = "点击复制验证码";
  chip.setAttribute("role", "button");
  chip.addEventListener("click", (event) => {
    event.stopPropagation();
    copyValue(code);
  });
  return chip;
}

function renderToken() {
  const panel = byId("token-status").parentElement;
  panel.hidden = !account;
  byId("current-mailbox").hidden = !account;
  if (currentEmail.textContent !== (account?.email || "")) currentEmail.textContent = account?.email || "";
  refresh.disabled = !account;
  folders.forEach((button) => {
    button.disabled = !account;
    button.setAttribute("aria-pressed", button.dataset.folder === folder);
  });
  if (!account) return;
  byId("token-status").textContent = account.status;
  byId("token-status").classList.toggle("problem", account.needsAuth || account.status === "缺少 Client ID");
  const dates = [];
  if (account.status !== "待授权") dates.push("刷新令牌到期时间未知");
  if (account.checkedAt) dates.push(`上次验证 ${formattedTime(account.checkedAt)}`);
  if (account.lastKeepAliveAt) dates.push(`上次保活 ${formattedTime(account.lastKeepAliveAt)}${account.keepAliveState && account.keepAliveState !== "ok" ? "（异常）" : ""}`);
  if (account.recoveryEmail) dates.push(`恢复邮箱 ${account.recoveryEmail}`);
  if (account.accessExpiresAt) dates.push(`访问令牌预计到期 ${formattedTime(account.accessExpiresAt)}`);
  if (dates.length > 1) dates.push("北京时间");
  if (!hasOAuth) dates.push("微软授权待配置");
  byId("token-dates").textContent = dates.join(" · ");
  authorize.disabled = false;
  authorize.textContent = account.status === "待授权" ? "用 Microsoft 授权" : "用 Microsoft 重新授权";
}

function renderAccounts() {
  const query = search.value.trim().toLowerCase();
  const matches = accounts.filter((item) => item.email.includes(query));
  accountList.replaceChildren();
  byId("account-count").textContent = `${accounts.length} 个`;
  for (const item of matches) {
    const row = element("div", "", "row account");
    row.dataset.id = item.id;
    if (!exportSelection && item.id === account?.id) row.classList.add("selected");
    const button = element("button", "", "account-action");
    button.type = "button";
    button.setAttribute("aria-labelledby", `email-${item.id}`);
    button.setAttribute("aria-describedby", `mailbox-status-${item.id}`);
    button.setAttribute("aria-pressed", exportSelection ? exportSelection.has(item.id) : item.id === account?.id);
    const caption = element("span", "", "account-caption");
    const email = element("strong", item.email, "account-address");
    email.id = `email-${item.id}`;
    email.dir = "ltr";
    const mailboxStatus = element("span", item.status, "muted status-line");
    mailboxStatus.id = `mailbox-status-${item.id}`;
    mailboxStatus.dataset.health = item.health || "";
    caption.append(email, mailboxStatus);
    const marker = exportSelection ? element("span", exportSelection.has(item.id) ? "✓" : "", "export-check") :
      element("span", item.email[0].toUpperCase(), "avatar");
    marker.setAttribute("aria-hidden", "true");
    row.append(button, marker, caption);
    if (!exportSelection) {
      const checkOne = element("span", "⟳", "account-check");
      checkOne.title = "体检这个邮箱的令牌";
      checkOne.setAttribute("role", "button");
      checkOne.setAttribute("aria-label", `体检 ${item.email}`);
      checkOne.addEventListener("click", async (event) => {
        event.stopPropagation();
        checkOne.classList.add("busy");
        try {
          const data = await api(`/api/accounts/${item.id}/check`, { body: {} });
          replaceAccounts(data.accounts);
          const { state } = data.result;
          if (state === "ok") notice(`${item.email}：令牌可用。`);
          else if (state === "expired") notice(`${item.email}：令牌已过期。`, true);
          else notice(`${item.email}：体检未完成（${data.result.error || state}）。`, true);
        } catch (error) {
          notice(error.message, true);
        }
      });
      row.append(checkOne);
      const quick = element("div", "", "account-actions");
      const openFolder = (name, label) => {
        const action = element("button", label, "button account-quick");
        action.type = "button";
        action.addEventListener("click", (event) => {
          event.stopPropagation();
          selectAccount(item.id, name);
        });
        return action;
      };
      const removeOne = element("button", "删除", "button account-quick danger");
      removeOne.type = "button";
      removeOne.setAttribute("aria-label", `删除 ${item.email}`);
      removeOne.addEventListener("click", (event) => {
        event.stopPropagation();
        // 复用既有移除确认流程：先备好它要读的账号上下文，再触发同一个入口。
        credentialsId = item.id;
        savedCredentials = { email: item.email };
        byId("open-remove-account").click();
      });
      quick.append(openFolder("inbox", "收件箱"), openFolder("junk", "垃圾箱"), removeOne);
      row.append(quick);
    }
    if (exportSelection) row.dataset.selecting = "";
    let previousSelection = "";
    email.addEventListener("pointerdown", () => {
      previousSelection = window.getSelection()?.toString() || "";
    });
    email.addEventListener("click", () => {
      const selection = window.getSelection();
      if (selection && !selection.isCollapsed && selection.containsNode(email, true) && selection.toString() !== previousSelection) return;
      button.click();
    });
    button.addEventListener("click", () => {
      if (!exportSelection) return selectAccount(item.id);
      if (exportSelection.has(item.id)) exportSelection.delete(item.id);
      else exportSelection.add(item.id);
      button.setAttribute("aria-pressed", exportSelection.has(item.id));
      marker.textContent = exportSelection.has(item.id) ? "✓" : "";
      renderExportActions();
    });
    accountList.append(row);
  }
  if (!matches.length) accountList.append(element("p", accounts.length ? "没有匹配的邮箱。" : "导入邮箱后即可取件。", "empty"));
  renderExportActions();
}

function renderExportActions() {
  byId("export-actions").hidden = !exportSelection;
  byId("open-export").disabled = !accounts.length || Boolean(exportSelection);
  if (!exportSelection) return;
  const all = accounts.length > 0 && accounts.every(({ id }) => exportSelection.has(id));
  byId("export-all").textContent = all ? "取消全选" : "全选";
  const download = byId("open-export-dialog");
  download.disabled = exportSelection.size === 0;
  download.textContent = exportSelection.size ? `导出所选（${exportSelection.size}）` : "导出所选";
}

byId("open-export").addEventListener("click", () => {
  exportSelection = new Set();
  setView("accounts");
  renderAccounts();
  byId("export-all").focus();
});
byId("export-all").addEventListener("click", () => {
  exportSelection = accounts.every(({ id }) => exportSelection.has(id)) ? new Set() : new Set(accounts.map(({ id }) => id));
  renderAccounts();
});
byId("cancel-export").addEventListener("click", () => {
  exportSelection = undefined;
  renderAccounts();
  byId("open-export").focus();
});

// HTML 正文在沙箱 iframe 里渲染：注入 <base target="_blank"> 让所有链接走新标签，
// 再补一段基础样式约束图片与表格宽度、掐掉横向滚动（固定宽表格/长链接容易撑出横滚），
// 字体与页面保持协调。基础样式在 head、邮件自带样式在正文里更靠后，普通声明会被邮件样式覆盖
// （这是想要的，邮件排版优先），带 !important 的几条（图片/表格限宽、禁横滚）则始终压得住。
const mailFrameStyle = [
  "body { margin: 0; padding: 2px; font-family: \"Instrument Sans\", \"Microsoft YaHei UI\", system-ui, sans-serif; font-size: 14px; line-height: 1.7; color: #142e31; overflow-wrap: anywhere; }",
  "html, body { overflow-x: hidden !important; }",
  "img { max-width: 100% !important; height: auto !important; }",
  "table { max-width: 100% !important; }",
  "td, th { word-break: break-word; }",
  "pre { white-space: pre-wrap; }",
  "a { color: #136956; overflow-wrap: anywhere; }"
].join("\n");

function mailDocument(bodyHtml) {
  return `<!doctype html><html><head><meta charset="utf-8"><base target="_blank"><style>${mailFrameStyle}</style></head><body>${bodyHtml}</body></html>`;
}

function renderReader(message, placeholder = "选择一封邮件查看正文。") {
  reader.replaceChildren();
  reader.classList.remove("html-mode");
  if (!message) {
    reader.append(element("p", placeholder, "empty"));
    return;
  }
  const letter = element("article", "", "letter");
  const sender = element("div", "", "sender-line");
  const identity = element("div");
  identity.append(element("b", message.sender), element("span", message.address, "muted"));
  sender.append(element("span", message.sender?.[0], "avatar"), identity, element("time", formattedTime(message.receivedDateTime)));
  letter.append(element("h3", message.subject), sender);
  const code = extractVerificationCode(message.subject, message.body);
  if (code) {
    const row = element("div", "", "code-row");
    row.append(codeChip(code, `验证码 ${code} · 点击复制`));
    letter.append(row);
  }
  if (message.bodyHtml) {
    // 头部信息（主题/发件人/验证码）留在 iframe 外的 DOM，iframe 只承载正文并占满剩余高度内部滚动。
    // sandbox 只给 allow-popups：脚本与同源访问都被禁掉，链接靠 base target 在新标签打开。
    reader.classList.add("html-mode");
    const frame = element("iframe", "", "mail-frame");
    frame.setAttribute("sandbox", "allow-popups");
    frame.setAttribute("title", "邮件 HTML 正文");
    frame.srcdoc = mailDocument(message.bodyHtml);
    letter.append(frame);
  } else {
    letter.append(element("p", message.body || "（无正文）", "letter-body"));
  }
  reader.append(letter);
}

function renderMessages() {
  mailList.replaceChildren();
  for (const message of messages) {
    const button = element("button", "", "row mail");
    button.type = "button";
    button.setAttribute("aria-pressed", message.id === selectedMessage);
    const line = element("span", "", "subject-line");
    line.append(element("strong", message.subject, "mail-title"), element("time", formattedTime(message.receivedDateTime)));
    button.append(line, element("span", message.sender, "muted"), element("span", message.snippet, "snippet"));
    const code = extractVerificationCode(message.subject, message.snippet);
    if (code) button.append(codeChip(code));
    button.addEventListener("click", () => openMessage(message.id, button));
    mailList.append(button);
  }
}

function updateAccount(updated) {
  const index = accounts.findIndex(({ id }) => id === updated.id);
  if (index !== -1) accounts[index] = updated;
  if (account?.id === updated.id) {
    account = updated;
    renderToken();
    const current = [...accountList.children].find((row) => row.dataset.id === updated.id);
    const statusNode = current?.querySelector(".status-line");
    if (statusNode) {
      statusNode.textContent = updated.status;
      statusNode.dataset.health = updated.health || "";
    }
  }
}

function replaceAccounts(items) {
  accounts = items;
  account = accounts.find(({ id }) => id === account?.id);
  renderAccounts();
  renderToken();
}

function selectAccount(id, targetFolder = "inbox") {
  account = accounts.find((item) => item.id === id);
  if (!account) return;
  stopDevicePoll();
  byId("device-panel").hidden = true;
  folder = targetFolder;
  if (!exportSelection) {
    for (const row of accountList.children) {
      row.querySelector(".account-action")?.setAttribute("aria-pressed", row.dataset.id === id);
      row.classList.toggle("selected", row.dataset.id === id);
    }
  }
  setView("mail");
  fetchFolder();
  if (window.matchMedia("(max-width: 820px)").matches) refresh.focus();
}

function mailKey(id = account?.id, name = folder) {
  return `${id}:${name}`;
}

function purgeMailCache(id) {
  for (const key of mailCache.keys()) if (key.startsWith(`${id}:`)) mailCache.delete(key);
}

function stopAutoRefresh() {
  if (autoRefreshTimer) clearInterval(autoRefreshTimer);
  autoRefreshTimer = undefined;
}

function startAutoRefresh() {
  stopAutoRefresh();
  if (!account || document.hidden) return;
  autoRefreshTimer = setInterval(() => refreshMail(), AUTO_REFRESH_MS);
}

// 打开某个邮箱/文件夹：有缓存先渲染缓存（不转圈），随即静默刷新一次，并为它启动自动刷新。
function fetchFolder() {
  stopAutoRefresh();
  messageRequest?.abort();
  selectedMessage = undefined;
  renderToken();
  renderReader();
  if (!account) {
    messages = [];
    renderMessages();
    return setStatus("从邮箱列表选择一个账号。");
  }
  const cached = mailCache.get(mailKey());
  if (cached) {
    messages = cached;
    renderMessages();
    setStatus(cached.length ? `最近 ${cached.length} 封` : "此文件夹暂无邮件");
  } else {
    messages = [];
    renderMessages();
    setStatus("正在取件…");
  }
  refreshMail();
  startAutoRefresh();
}

// 静默刷新当前邮箱/文件夹：进行中与失败时都保留已显示的列表，只有成功才替换缓存与列表；
// 列表重渲染不动正文区，已打开的邮件保持打开。
async function refreshMail() {
  if (!account) return;
  const { id } = account;
  const name = folder;
  const key = mailKey(id, name);
  mailRequest?.abort();
  const controller = new AbortController();
  mailRequest = controller;
  try {
    const data = await api(`/api/accounts/${id}/mail?folder=${name}`, { signal: controller.signal });
    if (controller.signal.aborted) return;
    mailCache.set(key, data.messages);
    updateAccount(data.account);
    if (account?.id === id && folder === name) {
      messages = data.messages;
      renderMessages();
      setStatus(messages.length ? `最近 ${messages.length} 封` : "此文件夹暂无邮件");
    }
  } catch (error) {
    if (controller.signal.aborted) return;
    if (account?.id !== id || folder !== name) return;
    if (mailCache.has(key)) {
      setStatus("刷新失败，显示上次结果", true);
      return;
    }
    setStatus(error.message, true);
    try {
      const data = await api("/api/accounts", { signal: controller.signal });
      const latest = data.accounts.find((item) => item.id === id);
      if (latest && !controller.signal.aborted) updateAccount(latest);
    } catch { /* Keep the original fetch error visible. */ }
  }
}

document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    stopAutoRefresh();
  } else if (account) {
    refreshMail();
    startAutoRefresh();
  }
});

async function openMessage(id, button) {
  messageRequest?.abort();
  const controller = new AbortController();
  messageRequest = controller;
  selectedMessage = id;
  for (const row of mailList.children) row.setAttribute("aria-pressed", row === button);
  setView("reader");
  if (window.matchMedia("(max-width: 820px)").matches) viewButtons[2].focus();
  renderReader(null, "正在读取正文…");
  try {
    const data = await api(`/api/accounts/${account.id}/mail/${encodeURIComponent(id)}?folder=${folder}`, { signal: controller.signal });
    if (controller.signal.aborted) return;
    updateAccount(data.account);
    renderReader(data.message);
  } catch (error) {
    if (!controller.signal.aborted) renderReader(null, error.message);
  }
}

function channelLabel(protocol) {
  if (protocol.startsWith("imap")) return "IMAP 通道";
  if (protocol.startsWith("pop")) return "POP 通道";
  return `${protocol} 通道`;
}

function previewImport() {
  const custom = delimiterMode.value === "custom";
  customDelimiter.disabled = !custom;
  byId("custom-delimiter-field").hidden = !custom;
  const separator = custom ? customDelimiter.value : "";
  const fromFile = Boolean(fileImport);
  const rows = fromFile ? fileImport?.rows || [] : custom && !separator ? [] : parseImport(importInput.value, separator);
  const groups = groupImportRows(rows);
  const existing = new Set(accounts.map(({ email }) => email));
  const results = byId("import-results");
  const header = byId("import-headings");
  const hasExtra = rows.some((row) => row.extra?.length);
  header.replaceChildren();
  for (const label of ["行", "账号", ...(fromFile ? [] : ["密码"]), "Client ID", "Refresh Token", ...(hasExtra ? ["其他字段"] : []), "状态"]) {
    const heading = element("th", label);
    heading.scope = "col";
    header.append(heading);
  }
  const fragment = document.createDocumentFragment();
  let included = 0;
  let pending = false;
  for (const [email, candidates] of groups) {
    const conflict = existing.has(email) || candidates.length > 1;
    const choice = importChoices.get(email);
    if (conflict && choice === undefined) pending = true;
    else if (choice !== 0) included += 1;
  }
  for (const row of rows) {
    const tr = element("tr");
    const email = normalizeEmail(row.email);
    const candidates = groups.get(email);
    const valid = candidates?.includes(row);
    const conflict = valid && (existing.has(email) || candidates.length > 1);
    const values = [String(row.line), row.email, ...(fromFile ? [] : [row.password]), row.clientId,
      fromFile ? (row.hasToken ? "已包含" : "—") : row.refreshToken];
    if (hasExtra) values.push(row.extra?.join(separator || " / "));
    values.forEach((value, index) => {
      const hiddenField = !fromFile && (index === 2 || index === 4);
      const cell = element("td", hiddenField && value ? "" : value || "—");
      if (hiddenField && value) {
        const reveal = element("details", "", "import-secret");
        reveal.append(element("summary", "查看"), element("code", value));
        cell.append(reveal);
      }
      tr.append(cell);
    });
    let state = "";
    if (row.ambiguous) state = "有歧义，未导入";
    else if (!valid) state = "未能解析";
    else if (conflict && candidates[0] !== row) state = `与第 ${candidates[0].line} 行重复`;
    else if (!conflict) state = (row.protocol ? `将导入 · ${channelLabel(row.protocol)}` : "将导入") + (row.recoveryEmail ? " · 含恢复邮箱" : "");
    const decision = element("td", state);
    if (state === "未能解析") decision.classList.add("problem");
    if (conflict && candidates[0] === row) {
      const select = element("select");
      select.setAttribute("aria-label", `保留 ${email}`);
      const placeholder = new Option("选择保留版本", "");
      placeholder.disabled = true;
      select.add(placeholder);
      if (existing.has(email)) select.add(new Option("保留现有账号", "0"));
      for (const candidate of candidates) {
        const label = candidates.length === 1 ? "使用导入的账号" : `使用第 ${candidate.line} 行`;
        select.add(new Option(label, String(candidate.line)));
      }
      select.value = String(importChoices.get(email) ?? "");
      select.addEventListener("change", () => {
        importChoices.set(email, Number(select.value));
        previewImport();
        [...results.querySelectorAll("select")].find((item) => item.getAttribute("aria-label") === select.getAttribute("aria-label"))?.focus();
      });
      decision.replaceChildren(select);
    }
    tr.append(decision);
    fragment.append(tr);
  }
  results.replaceChildren(fragment);
  byId("import-preview").hidden = !rows.length && (fromFile || !custom || Boolean(separator));
  byId("import-table").hidden = !rows.length;
  const failedLines = rows.filter((row) => !row.ambiguous && !groups.get(normalizeEmail(row.email))?.includes(row)).map((row) => row.line);
  const ambiguousLines = rows.filter((row) => row.ambiguous).map((row) => row.line);
  const parts = [];
  if (!fromFile && custom && !separator) {
    parts.push("输入分隔符后显示预览。");
  } else if (rows.length) {
    parts.push(`共 ${rows.length} 行，识别出 ${groups.size} 个账号`);
    if (included) parts.push(`将导入 ${included} 个`);
    if (pending) parts.push("有重复邮箱，请先选择要保留的版本");
    if (ambiguousLines.length) parts.push(`第 ${ambiguousLines.join("、")} 行有歧义，未计入`);
    if (failedLines.length) parts.push(`第 ${failedLines.join("、")} 行未能解析`);
  }
  byId("import-summary").textContent = parts.join(" · ");
  const save = byId("save-import");
  save.disabled = pending || !included;
  save.textContent = included ? `确认导入 ${included} 个邮箱` : "确认导入";
}

const importDialog = byId("import-dialog");
const importForm = byId("import-form");
const importDrop = byId("import-drop");
const fileName = byId("import-file-name");
const fileButton = byId("preview-file");
const fileInput = byId("account-file");
const filePassword = byId("account-file-password");
const importError = importForm.querySelector(".problem");

function showImportFile(name = "") {
  const encrypted = Boolean(fileImport);
  byId("import-file-fields").hidden = !encrypted;
  byId("import-text-label").hidden = encrypted;
  byId("import-delimiter").hidden = encrypted;
  byId("import-drop-hint").hidden = encrypted;
  importInput.hidden = encrypted;
  fileName.textContent = name;
  fileName.hidden = !name;
  importError.hidden = true;
  importChoices.clear();
  previewImport();
}

function resetImportFile() {
  importFileVersion += 1;
  fileImport = undefined;
  fileInput.value = "";
  filePassword.value = "";
  fileButton.disabled = false;
  importDrop.removeAttribute("data-dragging");
  showImportFile();
}

function reportImportError(message) {
  importError.textContent = message;
  importError.hidden = false;
}

async function readImportFile(file) {
  if (!file || importForm.hasAttribute("aria-busy")) return;
  const version = ++importFileVersion;
  importError.hidden = true;
  const isCurrent = () => version === importFileVersion && importDialog.open && !importForm.hasAttribute("aria-busy");
  try {
    if (file.size > 8_000_000) throw new Error("文件太大，请分批导入。");
    const content = await file.text();
    if (!isCurrent()) return;
    if (/\.json$/i.test(file.name) || /^\s*\{/.test(content)) {
      const backup = JSON.parse(content);
      if (backup?.format !== "getmail-backup") throw new Error("请选择 GetMail 导出的加密备份，或导入 TXT。");
      fileImport = { backup, rows: [] };
      filePassword.value = "";
      fileButton.disabled = false;
      showImportFile(file.name);
      filePassword.focus();
    } else {
      if (content.length > importInput.maxLength) throw new Error("账号文本太长，请分批导入。");
      if (content.includes("\0")) throw new Error("无法读取此文本，请保存为 UTF-8 编码的 TXT。");
      fileImport = undefined;
      filePassword.value = "";
      importInput.value = content;
      showImportFile(file.name);
    }
  } catch (error) {
    if (isCurrent()) reportImportError(error instanceof SyntaxError ? "无法读取加密备份。" : error.message);
  }
}

byId("choose-import-file").addEventListener("click", () => fileInput.click());
fileInput.addEventListener("change", () => {
  const [file] = fileInput.files;
  fileInput.value = "";
  readImportFile(file);
});
byId("clear-import-file").addEventListener("click", () => {
  resetImportFile();
  importInput.focus();
});
importDialog.addEventListener("dragover", (event) => {
  if (!event.dataTransfer.types.includes("Files")) return;
  event.preventDefault();
  if (!importForm.hasAttribute("aria-busy")) importDrop.setAttribute("data-dragging", "");
});
importDialog.addEventListener("dragleave", (event) => {
  if (!importDialog.contains(event.relatedTarget)) importDrop.removeAttribute("data-dragging");
});
importDialog.addEventListener("drop", (event) => {
  importDrop.removeAttribute("data-dragging");
  if (!event.dataTransfer.files.length) return;
  event.preventDefault();
  if (event.dataTransfer.files.length > 1) return reportImportError("请每次拖入一个文件。");
  readImportFile(event.dataTransfer.files[0]);
});
filePassword.addEventListener("input", () => {
  if (!fileImport) return;
  fileImport.rows = [];
  importError.hidden = true;
  importChoices.clear();
  previewImport();
});
filePassword.addEventListener("keydown", (event) => {
  if (event.key !== "Enter") return;
  event.preventDefault();
  fileButton.click();
});
fileButton.addEventListener("click", async () => {
  const selected = fileImport;
  if (!selected) return;
  importError.hidden = true;
  fileButton.disabled = true;
  const password = filePassword.value;
  try {
    const data = await api("/api/accounts/import-file/preview", { body: { password, backup: selected.backup } });
    if (!importDialog.open || selected !== fileImport || password !== filePassword.value) return;
    selected.rows = data.rows;
    importChoices.clear();
    replaceAccounts(data.accounts);
    previewImport();
  } catch (error) {
    if (importDialog.open && selected === fileImport && password === filePassword.value) reportImportError(error.message);
  } finally {
    if (selected === fileImport) fileButton.disabled = false;
  }
});

function wireDialog(name, submit, prepare, clear, trigger = `open-${name}`) {
  const dialog = byId(`${name}-dialog`);
  const form = byId(`${name}-form`);
  const errorNode = form.querySelector(".problem");
  let busy = false;
  byId(trigger).addEventListener("click", async () => {
    if (busy) return;
    form.reset();
    errorNode.hidden = true;
    if (prepare) {
      busy = true;
      try {
        if (!await prepare()) return;
      } catch (error) {
        notice(error.message, true);
        return;
      } finally {
        busy = false;
      }
    }
    if (name === "import") previewImport();
    dialog.showModal();
  });
  for (const button of form.querySelectorAll("[data-close]")) {
    button.addEventListener("click", () => { if (!busy) dialog.close(); });
  }
  dialog.addEventListener("cancel", (event) => { if (busy) event.preventDefault(); });
  dialog.addEventListener("close", () => {
    form.reset();
    errorNode.textContent = "";
    clear?.();
    if (name === "import") previewImport();
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (busy || form.querySelector('[type="submit"]')?.disabled) return;
    const values = Object.fromEntries(new FormData(form));
    const fields = [...form.elements].filter((item) => !item.disabled);
    for (const field of fields) field.disabled = true;
    form.setAttribute("aria-busy", "true");
    busy = true;
    errorNode.hidden = true;
    try {
      await submit(values);
      dialog.close();
    } catch (error) {
      errorNode.textContent = error.message;
      errorNode.hidden = false;
    } finally {
      busy = false;
      form.removeAttribute("aria-busy");
      for (const field of fields) field.disabled = false;
      if (name === "import" && dialog.open) previewImport();
    }
  });
}

function applyImportResult(data) {
  search.value = "";
  replaceAccounts(data.accounts);
  setView("accounts");
  for (const id of data.replacedIds) purgeMailCache(id);
  if (data.replacedIds.includes(account?.id)) {
    stopAutoRefresh();
    mailRequest?.abort();
    messageRequest?.abort();
    messages = [];
    selectedMessage = undefined;
    renderMessages();
    renderReader();
    setStatus("邮箱授权已更新，点击邮箱重新取件。");
  }
  notice(`已导入 ${data.imported} 个邮箱。`);
}

// 导入只做本地解析与预览，必须由用户点「确认导入」才提交，不再自动落库。
wireDialog("import", async () => {
  const fromFile = Boolean(fileImport);
  const choices = Object.fromEntries(importChoices);
  const body = fromFile ? { password: filePassword.value, backup: fileImport.backup, choices } :
    { text: importInput.value, separator: delimiterMode.value === "custom" ? customDelimiter.value : "", choices };
  let data;
  try {
    data = await api(fromFile ? "/api/accounts/import-file" : "/api/accounts/import", { body });
  } catch (error) {
    if (error.status === 409) {
      importChoices.clear();
      replaceAccounts((await api("/api/accounts")).accounts);
    }
    throw error;
  }
  applyImportResult(data);
}, () => {
  resetImportFile();
  return true;
}, resetImportFile);
wireDialog("credentials", async (values) => {
  for (const field of ["clientId", "refreshToken"]) {
    if (values[field].trim() === savedCredentials[field]) values[field] = "";
  }
  const data = await api(`/api/accounts/${credentialsId}/credentials`, { body: values });
  replaceAccounts(data.accounts);
  if (data.changed) {
    notice("已保存邮箱。");
    if (account?.id === credentialsId) fetchFolder();
  }
}, async () => {
  const selected = account;
  if (!selected) return false;
  const saved = await api(`/api/accounts/${selected.id}/credentials/view`, { body: {} });
  if (account?.id !== selected.id) return false;
  credentialsId = selected.id;
  credentialsForm.elements.email.value = selected.email;
  credentialsForm.elements.clientId.value = saved.clientId;
  savedCredentials = { ...saved, email: selected.email };
  byId("rename-hint").hidden = true;
  tokenField.value = saved.refreshToken;
  return true;
}, () => {
  savedCredentials = undefined;
  credentialsId = undefined;
});
credentialsForm.elements.email.addEventListener("input", () => {
  byId("rename-hint").hidden = normalizeEmail(credentialsForm.elements.email.value) === savedCredentials?.email;
});
wireDialog("remove-account", async () => {
  const id = credentialsId;
  const data = await api(`/api/accounts/${id}/remove`, { body: {} });
  exportSelection?.delete(id);
  purgeMailCache(id);
  if (account?.id === id) {
    stopAutoRefresh();
    mailRequest?.abort();
    messageRequest?.abort();
    messages = [];
    selectedMessage = undefined;
    renderMessages();
    renderReader();
    setStatus("从邮箱列表选择一个账号。");
    setView("accounts");
  }
  replaceAccounts(data.accounts);
  byId("credentials-dialog").close();
  notice("已移除邮箱。");
  requestAnimationFrame(() => search.focus());
}, () => {
  if (!credentialsId) return false;
  byId("remove-account-address").textContent = savedCredentials.email;
  return true;
});
wireDialog("export", async ({ password }) => {
  const backup = await api("/api/backup/export", { body: { password, ids: [...exportSelection] } });
  const url = URL.createObjectURL(new Blob([JSON.stringify(backup)], { type: "application/json" }));
  const link = element("a");
  link.href = url;
  link.download = `getmail-accounts-${new Date().toISOString().slice(0, 10)}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  exportSelection = undefined;
  renderAccounts();
}, () => {
  byId("export-count").textContent = `导出 ${exportSelection.size} 个邮箱。`;
  return true;
}, undefined, "open-export-dialog");

const settingsDialog = byId("settings-dialog");
const settingsStatus = byId("settings-status");
const microsoftForm = byId("microsoft-settings-form");
const loginForm = byId("login-settings-form");
const keepaliveForm = byId("keepalive-settings-form");
let settingsBusy = false;

function settingsMessage(message, problem = false) {
  settingsStatus.textContent = message;
  settingsStatus.classList.toggle("problem", problem);
}

function showSettingsTab(tab) {
  for (const [name, form] of [["microsoft", microsoftForm], ["login", loginForm], ["keepalive", keepaliveForm]]) {
    form.hidden = name !== tab;
    byId(`settings-${name}`).setAttribute("aria-pressed", name === tab);
  }
  settingsMessage("");
}

function fillSettings(data) {
  hasOAuth = data.hasOAuth;
  loginForm.elements.username.value = data.username;
  microsoftForm.elements.redirectUri.value = data.redirectUri;
  microsoftForm.elements.clientId.value = data.clientId;
  microsoftForm.elements.clientSecret.value = "";
  byId("secret-hint").textContent = hasOAuth ? "客户端 ID 相同时，密钥留空可沿用。" : "填写 Entra 中的密钥「值」。";
  keepaliveForm.elements.enabled.checked = data.keepAlive?.enabled !== false;
  keepaliveForm.elements.intervalDays.value = String(data.keepAlive?.intervalDays || 7);
  const last = data.keepAliveStatus;
  byId("keepalive-status").textContent = last
    ? `上次保活 ${formattedTime(last.lastRunAt)}：成功 ${last.summary.ok} · 过期 ${last.summary.expired} · 异常 ${last.summary.failed}`
    : "尚未运行过保活。";
  renderToken();
}

async function openSettings() {
  if (settingsBusy || settingsDialog.open) return;
  settingsBusy = true;
  try {
    fillSettings(await api("/api/settings"));
    showSettingsTab("microsoft");
    settingsDialog.showModal();
  } catch (error) {
    notice(error.message, true);
  } finally {
    settingsBusy = false;
  }
}

byId("open-settings").addEventListener("click", openSettings);
for (const tab of ["microsoft", "login", "keepalive"]) {
  byId(`settings-${tab}`).addEventListener("click", () => { if (!settingsBusy) showSettingsTab(tab); });
}
settingsDialog.addEventListener("cancel", (event) => { if (settingsBusy) event.preventDefault(); });
settingsDialog.addEventListener("close", () => { microsoftForm.reset(); loginForm.reset(); keepaliveForm.reset(); });
for (const [kind, form] of [["microsoft", microsoftForm], ["login", loginForm], ["keepalive", keepaliveForm]]) {
  form.querySelector("[data-close-settings]").addEventListener("click", () => { if (!settingsBusy) settingsDialog.close(); });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (settingsBusy) return;
    settingsBusy = true;
    const save = form.querySelector("[type=submit]");
    save.disabled = true;
    try {
      const values = Object.fromEntries(new FormData(form));
      delete values.redirectUri;
      if (kind === "keepalive") {
        values.enabled = form.elements.enabled.checked;
        values.intervalDays = Number(form.elements.intervalDays.value);
      }
      const data = await api(`/api/settings/${kind}`, { body: values });
      if (kind === "microsoft") {
        fillSettings(data);
        settingsMessage("已保存。现在可为邮箱发起 Microsoft 授权。");
      } else if (kind === "keepalive") {
        fillSettings(data);
        settingsMessage("保活设置已保存。");
      } else {
        loginForm.reset();
        loginForm.elements.username.value = data.username;
        settingsMessage(`已更新。请用 ${data.username} 和新密码重新登录。`);
      }
    } catch (error) {
      settingsMessage(error.message, true);
    } finally {
      settingsBusy = false;
      save.disabled = false;
    }
  });
}

byId("keepalive-run").addEventListener("click", async () => {
  if (settingsBusy) return;
  settingsBusy = true;
  const button = byId("keepalive-run");
  button.disabled = true;
  button.textContent = "保活中…";
  try {
    const data = await api("/api/keepalive/run", { body: {} });
    if (data.summary?.skipped) {
      settingsMessage("保活正在运行中，稍后再看结果。");
    } else {
      replaceAccounts(data.accounts);
      const s = data.summary;
      settingsMessage(`保活完成：共 ${s.total} 个 · 成功 ${s.ok} · 过期 ${s.expired} · 异常 ${s.failed}`);
      byId("keepalive-status").textContent = `上次保活 ${formattedTime(Date.now())}：成功 ${s.ok} · 过期 ${s.expired} · 异常 ${s.failed}`;
    }
  } catch (error) {
    settingsMessage(error.message, true);
  } finally {
    settingsBusy = false;
    button.disabled = false;
    button.textContent = "立即保活全部";
  }
});

// 设备码授权：发起后展示短码并轮询，用户在微软官方页输码登录，成功即存令牌。
let devicePoll = null;
function stopDevicePoll() {
  if (devicePoll) {
    clearTimeout(devicePoll.timer);
    devicePoll = null;
  }
}

async function pollDevice(flowId, intervalSeconds) {
  const current = devicePoll;
  if (!current || current.flow !== flowId || !account) return;
  try {
    const data = await api(`/api/accounts/${account.id}/device-authorize/poll`, { body: { flow: flowId } });
    if (devicePoll !== current) return;
    if (data.state === "pending" || data.state === "slow") {
      const wait = (data.state === "slow" ? intervalSeconds + 5 : intervalSeconds) * 1000;
      current.timer = setTimeout(() => pollDevice(flowId, intervalSeconds), wait);
      return;
    }
    stopDevicePoll();
    if (data.state === "ok") {
      byId("device-panel").hidden = true;
      replaceAccounts(data.accounts);
      selectAccount(account.id);
      notice("设备码授权已保存，这个邮箱现在可以取件了。");
      return;
    }
    if (data.state === "saved") {
      replaceAccounts(data.accounts);
      renderToken();
      byId("device-status").textContent =
        `令牌已保存，但邮箱暂时没验证通过${data.detail ? `（${data.detail}）` : ""}。新授权下发常有几分钟延迟，等几分钟后点「收件箱」再试；若一直失败，可能是这个账号没开 IMAP，或刚才登录的不是这个账号。`;
      return;
    }
    byId("device-status").textContent = ({
      expired: "设备码已过期，请重新发起。",
      denied: "你在微软页面拒绝或取消了授权。",
      mismatch: "邮箱验证没通过：可能你登录的是另一个账号。令牌没有保存，请重试。",
      error: "微软未能完成授权，请重试。"
    }[data.state] || "授权未完成，请重试。") + (data.detail ? `（${data.detail}）` : "");
  } catch (error) {
    if (devicePoll === current) {
      stopDevicePoll();
      byId("device-status").textContent = error.message;
    }
  }
}

deviceAuthorize.addEventListener("click", async () => {
  if (!account) return;
  stopDevicePoll();
  deviceAuthorize.disabled = true;
  try {
    const data = await api(`/api/accounts/${account.id}/device-authorize`, { body: {} });
    byId("device-account-hint").textContent = account.email;
    byId("device-code").textContent = data.userCode;
    byId("device-link").href = data.verificationUrl;
    byId("device-status").textContent = "等待你在微软页面完成登录…";
    byId("device-panel").hidden = false;
    devicePoll = { flow: data.flow, timer: null };
    devicePoll.timer = setTimeout(() => pollDevice(data.flow, data.interval), data.interval * 1000);
  } catch (error) {
    notice(error.message, true);
  } finally {
    deviceAuthorize.disabled = false;
  }
});
byId("device-copy").addEventListener("click", () => copyValue(byId("device-code").textContent));
byId("device-cancel").addEventListener("click", () => {
  stopDevicePoll();
  byId("device-panel").hidden = true;
});

authorize.addEventListener("click", async () => {
  if (!account) return;
  if (!hasOAuth) {
    await openSettings();
    return;
  }
  authorize.disabled = true;
  try {
    const { url } = await api(`/api/accounts/${account.id}/authorize`, { body: {} });
    window.location.assign(url);
  } catch (error) {
    notice(error.message, true);
    authorize.disabled = false;
  }
});
refresh.addEventListener("click", () => {
  // 手动刷新后重启自动刷新计时，避免紧接着又被自动刷新撞上。
  refreshMail();
  startAutoRefresh();
});
byId("check-all").addEventListener("click", async () => {
  const button = byId("check-all");
  if (button.disabled) return;
  button.disabled = true;
  button.textContent = "体检中…";
  try {
    const data = await api("/api/accounts/check-all", { body: {} });
    replaceAccounts(data.accounts);
    const ok = data.results.filter((result) => result.state === "ok").length;
    const expired = data.results.filter((result) => result.state === "expired").length;
    const other = data.results.length - ok - expired;
    notice(`体检完成：可用 ${ok} 个${expired ? `，令牌已过期 ${expired} 个` : ""}${other ? `，其他状态 ${other} 个` : ""}。`, expired > 0);
  } catch (error) {
    notice(error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "体检全部";
  }
});
byId("copy-email").addEventListener("click", async () => {
  const email = currentEmail.textContent;
  if (!email) return;
  try {
    await navigator.clipboard.writeText(email);
    notice(`已复制 ${email}。`);
  } catch {
    if (currentEmail.textContent !== email) return;
    const range = document.createRange();
    range.selectNodeContents(currentEmail);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    notice("已选中邮箱地址，请按 Ctrl+C 或使用系统复制菜单。");
  }
});
search.addEventListener("input", renderAccounts);
folders.forEach((button) => button.addEventListener("click", () => {
  folder = button.dataset.folder;
  fetchFolder();
}));
viewButtons.forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
importInput.addEventListener("input", () => {
  importFileVersion += 1;
  showImportFile();
});
for (const input of [customDelimiter, delimiterMode]) input.addEventListener("input", () => {
  importError.hidden = true;
  importChoices.clear();
  previewImport();
});

const callback = new URLSearchParams(window.location.search);
const oauth = callback.get("oauth");
if (oauth) {
  history.replaceState(null, "", "/");
  const outcomes = {
    ok: "微软授权已保存。", cancelled: "微软授权已取消。", invalid: "授权请求已失效，请重新开始。",
    mismatch: "授权时选择的微软账号与当前邮箱不匹配。", unavailable: "暂时无法连接微软，请重试。",
    interaction: "微软需要再次确认登录。请从邮箱列表重新授权，并在微软页面选择该邮箱。",
    client: "微软未接受应用配置。请核对客户端 ID、客户端密钥和应用支持的账号类型。",
    scope: "微软未授予读取权限。请核对应用的 Mail.Read 和 User.Read 委托权限。",
    failed: "微软授权未完成，请检查应用配置后重试。"
  };
  notice(outcomes[oauth] || outcomes.failed, oauth !== "ok");
}
renderToken();
renderReader();
setStatus("从邮箱列表选择一个账号。");
try {
  const data = await api("/api/accounts");
  hasOAuth = data.hasOAuth;
  replaceAccounts(data.accounts);
  if (oauth === "ok") {
    // 批量授权衔接：还有待授权的邮箱就直接切过去，省得回列表再点一遍。
    const doneId = callback.get("account");
    const pending = accounts.filter((item) => item.id !== doneId &&
      (item.needsAuth || ["待授权", "需要重新授权", "令牌已过期"].includes(item.status)));
    if (pending.length) {
      selectAccount(pending[0].id);
      notice(`微软授权已保存。已切到下一个待授权邮箱 ${pending[0].email}（还剩 ${pending.length} 个），点「用 Microsoft 授权」继续。`);
    } else {
      selectAccount(doneId);
    }
  }
} catch (error) {
  notice(error.message, true);
}
