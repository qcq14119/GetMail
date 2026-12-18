import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { mkdtemp, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createApp } from "../index.js";
import { microsoft, channelForScope } from "../microsoft.js";
import { parseMessageSource } from "../imap.js";
import { parseImport } from "../public/import-parser.js";
import { extractVerificationCode } from "../public/verification-code.js";

const clientId = "00000000-0000-4000-8000-000000000001";
const password = "test-app-password";
const backupPassword = "test-backup-password";

test("automatic import keeps ambiguous lines out and handles custom separators literally", () => {
  const rows = parseImport([
    "one@example.com---example",
    `two@example.com--------${clientId}----sample-token`,
    "box@mail.example---team.com----demo",
    "hyphen@example.com-----demo",
    "ONE@example.com----duplicate"
  ].join("\n"), "");
  assert.deepEqual(rows.map((row) => row.included), [true, true, false, false, false]);
  assert.equal(rows[1].refreshToken, "sample-token");
  const [custom] = parseImport("box@mail.example---team.com||-demo", "||");
  assert.equal(custom.email, "box@mail.example---team.com");
  assert.equal(custom.password, "-demo");
  assert.equal(custom.included, true);
  for (const separator of ["----", "||"]) {
    const token = `M.example${separator}part${separator}`;
    const line = ["backup@example.com", "", clientId, token].join(separator);
    for (const mode of separator === "----" ? ["", separator] : [separator]) {
      const [row] = parseImport(line, mode);
      assert.equal(row.included, true);
      assert.equal(row.refreshToken, token);
    }
  }
});

test("import, isolated mail, refresh rotation, OAuth callback, and encrypted migration", async (t) => {
  const calls = [];
  let codeVerifier;
  const reply = (data, status = 200) => Response.json(data, { status });
  const ms = microsoft(async (input, options) => {
    const url = new URL(input);
    if (url.hostname === "login.microsoftonline.com") {
      const params = options.body;
      const incoming = params.get("refresh_token");
      calls.push(incoming || params.get("code"));
      if (incoming === "expired-token") return reply({ error: "invalid_grant" }, 400);
      if (incoming === "offline-token") return reply({}, 503);
      if (params.get("code")) codeVerifier = params.get("code_verifier");
      const access = incoming || params.get("code");
      return reply({ access_token: access, refresh_token: `rotated-${access}`, expires_in: 3600 });
    }
    assert.equal(url.hostname, "graph.microsoft.com");
    const token = options.headers.Authorization.slice(7);
    if (url.pathname === "/v1.0/me") return reply({ mail: token === "wrong-user" ? "other@example.com" : "pending@example.com" });
    const mail = { id: "message/1=", subject: `For ${token}`, from: { emailAddress: { name: "Sender" } }, bodyPreview: "Snippet" };
    if (url.pathname.includes("/mailFolders/")) return reply({ value: url.pathname.includes("/inbox/") ? [mail] : [] });
    assert.equal(options.headers.Prefer, 'outlook.body-content-type="html"');
    assert.equal(decodeURIComponent(url.pathname), "/v1.0/me/messages/message/1=");
    return reply({
      ...mail,
      body: { contentType: "html", content: '<p>Literal <b>text</b></p><img src="cid:logo1"><script>alert(1)</script>' },
      attachments: [{
        isInline: true, contentId: "logo1", contentType: "image/png",
        contentBytes: Buffer.from("png-bytes").toString("base64")
      }]
    });
  });

  async function start(dataDir, dataKey = randomBytes(32), origin = "http://localhost:47863") {
    const app = createApp({ appUrl: origin, password, dataDir, dataKey, clientId, clientSecret: "fixture-secret" }, ms);
    const server = await new Promise((resolve) => {
      const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
    });
    t.after(() => new Promise((resolve) => server.close(resolve)));
    const base = `http://127.0.0.1:${server.address().port}`;
    const auth = "Basic " + Buffer.from(`getmail:${password}`).toString("base64");
    return (endpoint, { body, headers, unauthenticated = false } = {}) => fetch(base + endpoint, {
      redirect: "manual",
      headers: {
        ...(!unauthenticated && { Authorization: auth }),
        ...(body && { "Content-Type": "application/json", Origin: origin }),
        ...headers
      },
      ...(body && { method: "POST", body: JSON.stringify(body) })
    });
  }

  const dataDir = await mkdtemp(join(tmpdir(), "getmail-test-"));
  const key = randomBytes(32);
  const api = await start(dataDir, key);
  assert.equal((await api("/api/accounts", { unauthenticated: true })).status, 401);
  assert.equal((await api("/api/accounts/import", { body: { text: "a@example.com" }, headers: { Origin: "http://elsewhere.test" } })).status, 403);
  const imported = await (await api("/api/accounts/import", { body: { text: [
    `first@example.com----discard-this-password----${clientId}----first-token`,
    `expired@example.com--------${clientId}----expired-token`,
    `offline@example.com--------${clientId}----offline-token`,
    "pending@example.com",
    "missing@example.com----password----missing-id-token"
  ].join("\n") } })).json();
  assert.equal(imported.imported, 5);
  assert.deepEqual(calls, []);
  const [first, expired, offline, pending, missing] = imported.accounts;
  assert.equal(missing.status, "缺少 Client ID");
  assert.doesNotMatch(JSON.stringify(imported), /first-token|discard-this-password/);
  assert.doesNotMatch(await readFile(join(dataDir, "accounts.sqlite"), "utf8"), /first-token|first@example.com|discard-this-password/);

  const mailPath = `/api/accounts/${first.id}/mail`;
  const [inbox, junk] = await Promise.all([api(mailPath), api(`${mailPath}?folder=junk`)]);
  assert.equal((await inbox.json()).messages[0].subject, "For first-token");
  assert.deepEqual((await junk.json()).messages, []);
  assert.deepEqual(calls, ["first-token"]);
  const detail = (await (await api(`${mailPath}/message%2F1%3D`)).json()).message;
  assert.equal(detail.body, "Literal text");
  assert.match(detail.bodyHtml, /<p>Literal <b>text<\/b><\/p>/);
  assert.ok(detail.bodyHtml.includes(`data:image/png;base64,${Buffer.from("png-bytes").toString("base64")}`));
  assert.doesNotMatch(detail.bodyHtml, /script|cid:/);
  assert.equal((await api(`/api/accounts/${expired.id}/mail`)).status, 409);
  assert.equal((await api(`/api/accounts/${offline.id}/mail`)).status, 503);
  const statuses = (await (await api("/api/accounts")).json()).accounts;
  assert.equal(statuses.find(({ id }) => id === expired.id).needsAuth, true);
  assert.equal(statuses.find(({ id }) => id === offline.id).needsAuth, undefined);

  const credentialsPath = `/api/accounts/${first.id}/credentials`;
  assert.equal((await api(`${credentialsPath}/view`, { body: {}, unauthenticated: true })).status, 401);
  assert.equal((await api(`${credentialsPath}/view`, { body: {}, headers: { Origin: "http://elsewhere.test" } })).status, 403);
  const credentialsResponse = await api(`${credentialsPath}/view`, { body: {} });
  assert.equal(credentialsResponse.headers.get("cache-control"), "no-store");
  assert.deepEqual(await credentialsResponse.json(), { clientId, refreshToken: "rotated-first-token" });
  assert.equal((await (await api(credentialsPath, { body: {} })).json()).changed, false);
  assert.equal((await api(credentialsPath, { body: {
    clientId: "00000000-0000-4000-8000-000000000002", refreshToken: "rotated-first-token"
  } })).status, 400);

  assert.equal((await api(`/api/accounts/${missing.id}/credentials`, { body: { clientId, refreshToken: "" } })).status, 200);
  assert.equal((await api(`/api/accounts/${missing.id}/mail`)).status, 200);
  async function begin() {
    const response = await api(`/api/accounts/${pending.id}/authorize`, { body: {} });
    const target = new URL((await response.json()).url);
    const cookie = response.headers.get("set-cookie").split(";")[0];
    return { target, cookie, callback: `/auth/microsoft/callback?state=${target.searchParams.get("state")}` };
  }
  for (const [error, outcome] of [["interaction_required", "interaction"], ["access_denied", "cancelled"], ["unauthorized_client", "client"]]) {
    const flow = await begin();
    const response = await api(`${flow.callback}&error=${error}&error_description=AADSTS16000`, { headers: { Cookie: flow.cookie } });
    assert.equal(response.headers.get("location"), `/?oauth=${outcome}`);
  }
  const wrong = await begin();
  assert.equal(wrong.target.origin + wrong.target.pathname, "https://login.microsoftonline.com/consumers/oauth2/v2.0/authorize");
  assert.equal(wrong.target.searchParams.get("login_hint"), pending.email);
  assert.equal((await api(`${wrong.callback}&code=wrong-user`)).headers.get("location"), "/?oauth=invalid");
  assert.equal((await api(`${wrong.callback}&code=wrong-user`, { headers: { Cookie: wrong.cookie } })).headers.get("location"), "/?oauth=mismatch");
  const right = await begin();
  const callback = await api(`${right.callback}&code=right-user`, { headers: { Cookie: right.cookie } });
  assert.equal(callback.headers.get("location"), `/?oauth=ok&account=${pending.id}`);
  assert.equal(createHash("sha256").update(codeVerifier).digest("base64url"), right.target.searchParams.get("code_challenge"));
  assert.equal((await api(`${right.callback}&code=right-user`, { headers: { Cookie: right.cookie } })).headers.get("location"), "/?oauth=invalid");
  const updated = await (await api(`/api/accounts/${pending.id}/credentials`, { body: { refreshToken: "new-app-token" } })).json();
  assert.equal(updated.accounts.find(({ id }) => id === pending.id).source, "microsoft");

  const restarted = await start(dataDir, key);
  const afterRestart = await (await restarted(mailPath)).json();
  assert.equal(afterRestart.messages[0].subject, "For rotated-first-token");
  assert.equal((await api("/api/backup/export", { body: { password: backupPassword, ids: [] } })).status, 400);
  const backup = await (await api("/api/backup/export", { body: { password: backupPassword, ids: [first.id, pending.id] } })).json();
  assert.doesNotMatch(JSON.stringify(backup), /first@example.com|rotated-first-token/);
  const destination = await start(await mkdtemp(join(tmpdir(), "getmail-restore-")));
  const filePath = "/api/accounts/import-file";
  assert.equal((await destination(`${filePath}/preview`, { body: { password: "wrong-password", backup } })).status, 400);
  const preview = await (await destination(`${filePath}/preview`, { body: { password: backupPassword, backup } })).json();
  assert.deepEqual(preview.rows.map(({ email }) => email), [first.email, pending.email]);
  assert.doesNotMatch(JSON.stringify(preview), /rotated-first-token/);
  const result = await (await destination(filePath, { body: { password: backupPassword, backup } })).json();
  assert.equal(result.imported, 2);
  assert.equal((await destination(filePath, { body: { password: backupPassword, backup } })).status, 409);
  const choices = { [first.email]: 0, [pending.email]: 2 };
  const duplicateFile = await (await destination(filePath, { body: { password: backupPassword, backup, choices } })).json();
  assert.equal(duplicateFile.skipped, 1);
  assert.deepEqual(duplicateFile.replacedIds, [result.accounts[1].id]);
  const text = "one@example.com\nONE@example.com----unused";
  assert.equal((await destination("/api/accounts/import", { body: { text } })).status, 409);
  const deduped = await (await destination("/api/accounts/import", { body: { text, choices: { "one@example.com": 2 } } })).json();
  assert.equal(deduped.imported, 1);
  assert.equal(deduped.skipped, 1);
  const moved = result.accounts.find(({ email }) => email === "first@example.com");
  assert.equal((await destination(`/api/accounts/${moved.id}/mail`)).status, 200);
  const movedPath = `/api/accounts/${moved.id}`;
  assert.equal((await destination(`${movedPath}/credentials`, { body: { email: pending.email } })).status, 409);
  assert.equal((await destination(`${movedPath}/credentials`, { body: { email: "invalid" } })).status, 400);
  const renamed = await (await destination(`${movedPath}/credentials`, { body: { email: " Fixed@Example.com " } })).json();
  assert.equal(renamed.accounts.find(({ id }) => id === moved.id).email, "fixed@example.com");
  assert.deepEqual(await (await destination(`${movedPath}/credentials/view`, { body: {} })).json(), { clientId: "", refreshToken: "" });
  assert.equal((await destination(`${movedPath}/mail`)).status, 409);
  assert.equal((await destination(`${movedPath}/remove`, { body: {}, unauthenticated: true })).status, 401);
  const removed = await (await destination(`${movedPath}/remove`, { body: {} })).json();
  assert.equal(removed.accounts.some(({ id }) => id === moved.id), false);
  assert.equal((await destination(`${movedPath}/mail`)).status, 404);
  assert.equal((await destination(`${movedPath}/remove`, { body: {} })).status, 404);

  const settingsPath = "/api/settings";
  assert.equal((await api(settingsPath, { unauthenticated: true })).status, 401);
  const newId = "00000000-0000-4000-8000-000000000002";
  assert.equal((await api(`${settingsPath}/microsoft`, { body: { clientId: newId } })).status, 400);
  const beforeChange = await begin();
  const saved = await (await api(`${settingsPath}/microsoft`, {
    body: { clientId: newId, clientSecret: "new-secret-value" }
  })).json();
  assert.equal(saved.clientId, newId);
  assert.doesNotMatch(JSON.stringify(saved), /new-secret-value/);
  assert.equal((await api(`${beforeChange.callback}&code=right-user`, { headers: { Cookie: beforeChange.cookie } })).headers.get("location"), "/?oauth=invalid");
  assert.equal((await begin()).target.searchParams.get("client_id"), newId);
  const login = { username: "owner", currentPassword: password, newPassword: "7" };
  assert.equal((await api(`${settingsPath}/login`, { body: { ...login, newPassword: "" } })).status, 400);
  assert.equal((await api(`${settingsPath}/login`, { body: { ...login, currentPassword: "incorrect" } })).status, 403);
  assert.equal((await api(`${settingsPath}/login`, { body: login })).status, 200);
  assert.equal((await api(settingsPath)).status, 401);
  const headers = { Authorization: "Basic " + Buffer.from(`owner:${login.newPassword}`).toString("base64") };
  const afterSettingsRestart = await start(dataDir, key);
  const persisted = await (await afterSettingsRestart(settingsPath, { headers })).json();
  assert.equal(persisted.clientId, newId);
  assert.equal(persisted.username, "owner");
  assert.doesNotMatch(await readFile(join(dataDir, "accounts.sqlite"), "utf8"), /new-secret-value/);
  const deployed = await start(await mkdtemp(join(tmpdir(), "getmail-deployed-")), randomBytes(32), "https://mail.example.com");
  const deployedAccounts = await (await deployed("/api/accounts/import", { body: { text: "deployed@example.com" } })).json();
  const authorize = await deployed(`/api/accounts/${deployedAccounts.accounts[0].id}/authorize`, { body: {} });
  const target = new URL((await authorize.json()).url);
  assert.equal(target.searchParams.get("redirect_uri"), "https://mail.example.com/auth/microsoft/callback");
  assert.match(authorize.headers.get("set-cookie"), /; Secure/);
});

test("invalid_grant classifies as expired and granted scope picks the mail channel", async () => {
  const failing = microsoft(async () => Response.json(
    { error: "invalid_grant", error_description: "AADSTS70000: The user could not be authenticated as the grant is expired." },
    { status: 400 }));
  await assert.rejects(
    failing.refresh({ clientId, refreshToken: "dead-token", source: "import" }),
    (error) => error.code === "expired" && error.status === 409);
  const scoped = microsoft(async (input, options) => {
    // 导入号刷新时不索要 Graph 范围，微软才不会拒绝商家令牌
    assert.equal(options.body.get("scope"), null);
    return Response.json({
      access_token: "access", refresh_token: "rotated", expires_in: 3600,
      scope: "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/SMTP.Send"
    });
  });
  const token = await scoped.refresh({ clientId, refreshToken: "seller-token", source: "import" });
  assert.equal(channelForScope(token.scope), "imap");
  assert.equal(channelForScope("https://graph.microsoft.com/Mail.Read offline_access"), "graph");
  assert.equal(channelForScope("https://outlook.office.com/IMAP.AccessAsUser.All https://graph.microsoft.com/Mail.Read"), "graph");
  assert.equal(channelForScope(undefined), "graph");
});

test("verification code extraction handles grouped and plain codes", () => {
  assert.equal(extractVerificationCode("Your code is 123456", "snippet"), "123456");
  assert.equal(extractVerificationCode("验证码 123-456，请勿泄露"), "123456");
  assert.equal(extractVerificationCode("安全代码：123 456"), "123456");
  assert.equal(extractVerificationCode("PIN 码 0420 已发送"), "0420");
  assert.equal(extractVerificationCode("会议纪要与下周安排"), "");
  assert.equal(extractVerificationCode("", undefined), "");
  // 主题里先出现长订单号时，正文中的 6 位验证码仍应被找到（分组/6 位优先于 4–8 位兜底）
  assert.equal(extractVerificationCode("订单 99887766 已发货", "您的验证码是 246810"), "246810");
});

test("parseMessageSource extracts the plain-text body from a sample eml", async () => {
  const eml = [
    "From: Svc <svc@example.com>",
    "Subject: Login code 654321",
    "Date: Mon, 16 Nov 2026 08:00:00 +0800",
    "MIME-Version: 1.0",
    'Content-Type: multipart/alternative; boundary="b1"',
    "",
    "--b1",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "Your verification code is 654321.",
    "--b1",
    "Content-Type: text/html; charset=utf-8",
    "",
    "<p>Your verification code is <b>654321</b>.</p>",
    "--b1--",
    ""
  ].join("\r\n");
  const parsed = await parseMessageSource(Buffer.from(eml));
  assert.equal(parsed.subject, "Login code 654321");
  assert.equal(parsed.sender, "Svc");
  assert.equal(parsed.address, "svc@example.com");
  assert.match(parsed.receivedDateTime, /^2026-11-16T00:00:00/);
  assert.match(parsed.text, /verification code is 654321/);
});

test("IMAP-scoped import accounts read via IMAP and check-all reports health", async (t) => {
  const imapCalls = [];
  const msStub = microsoft(async (input, options) => {
    const url = new URL(input);
    assert.equal(url.hostname, "login.microsoftonline.com");
    const incoming = options.body.get("refresh_token");
    if (incoming === "imap-dead-token") return Response.json({ error: "invalid_grant" }, { status: 400 });
    return Response.json({
      access_token: `at-${incoming}`, refresh_token: incoming, expires_in: 3600,
      scope: "https://outlook.office.com/IMAP.AccessAsUser.All https://outlook.office.com/POP.AccessAsUser.All"
    });
  });
  const imapStub = {
    async list(accessToken, email, folder) {
      imapCalls.push(["list", accessToken, email, folder]);
      return [{ id: "42", subject: "Code 123456", sender: "Svc", address: "svc@example.com", receivedDateTime: "2026-11-16T00:00:00.000Z", snippet: "Your code is 123456" }];
    },
    async message(accessToken, email, folder, uid) {
      imapCalls.push(["message", accessToken, email, folder, uid]);
      return { id: uid, subject: "Code 123456", sender: "Svc", address: "svc@example.com", receivedDateTime: "2026-11-16T00:00:00.000Z", snippet: "Your code is 123456", body: "Your code is 123456" };
    }
  };
  const app = createApp(
    { appUrl: "http://localhost:47863", password, dataDir: await mkdtemp(join(tmpdir(), "getmail-imap-")), dataKey: randomBytes(32) },
    msStub, imapStub);
  const server = await new Promise((resolve) => {
    const instance = app.listen(0, "127.0.0.1", () => resolve(instance));
  });
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const base = `http://127.0.0.1:${server.address().port}`;
  const auth = "Basic " + Buffer.from(`getmail:${password}`).toString("base64");
  const api = (endpoint, body) => fetch(base + endpoint, {
    headers: { Authorization: auth, ...(body && { "Content-Type": "application/json", Origin: "http://localhost:47863" }) },
    ...(body && { method: "POST", body: JSON.stringify(body) })
  });

  const imported = await (await api("/api/accounts/import", { text: [
    `imap-live@example.com----pw----${clientId}----imap-live-token`,
    `imap-dead@example.com--------${clientId}----imap-dead-token`
  ].join("\n") })).json();
  assert.equal(imported.imported, 2);
  const [live, dead] = imported.accounts;

  const inbox = await (await api(`/api/accounts/${live.id}/mail`)).json();
  assert.equal(inbox.messages[0].id, "42");
  assert.deepEqual(imapCalls[0], ["list", "at-imap-live-token", "imap-live@example.com", "inbox"]);
  assert.equal(inbox.account.channel, "imap");
  assert.equal(inbox.account.health, "ok");

  const detail = await (await api(`/api/accounts/${live.id}/mail/42?folder=junk`)).json();
  assert.equal(detail.message.body, "Your code is 123456");
  assert.deepEqual(imapCalls[1], ["message", "at-imap-live-token", "imap-live@example.com", "junk", "42"]);

  const deadMail = await api(`/api/accounts/${dead.id}/mail`);
  assert.equal(deadMail.status, 409);
  assert.equal((await deadMail.json()).code, "expired");

  const check = await (await api("/api/accounts/check-all", {})).json();
  const byEmail = new Map(check.results.map((result) => [result.email, result]));
  assert.equal(byEmail.get("imap-live@example.com").state, "ok");
  assert.equal(byEmail.get("imap-live@example.com").channel, "imap");
  assert.equal(byEmail.get("imap-dead@example.com").state, "expired");
  const deadAfter = check.accounts.find(({ id }) => id === dead.id);
  assert.equal(deadAfter.health, "expired");
  assert.equal(deadAfter.status, "令牌已过期");
  const liveAfter = check.accounts.find(({ id }) => id === live.id);
  assert.equal(liveAfter.health, "ok");
  assert.equal(liveAfter.status, "上次验证成功");

  const single = await (await api(`/api/accounts/${live.id}/check`, {})).json();
  assert.equal(single.result.state, "ok");
});

test("aiturn five-field export keeps the protocol marker out of the refresh token", () => {
  const [row] = parseImport(`seller@example.com----pw----${clientId}----M.seller-token----protocol=imap_xoauth2`, "");
  assert.equal(row.included, true);
  assert.equal(row.clientId, clientId);
  assert.equal(row.refreshToken, "M.seller-token");
  // 令牌本身含分隔符时仍完整保留，只有尾部的 protocol 标记段被剥掉
  const [joined] = parseImport(`seller@example.com----pw----${clientId}----M.a----b----protocol=imap_xoauth2`, "");
  assert.equal(joined.refreshToken, "M.a----b");
});

test("import rows expose the seller-declared protocol for the preview", () => {
  const [withProtocol] = parseImport(`seller@example.com----pw----${clientId}----M.seller-token----protocol=imap_xoauth2`, "");
  assert.equal(withProtocol.protocol, "imap_xoauth2");
  const [withoutProtocol] = parseImport(`plain@example.com----pw----${clientId}----M.plain-token`, "");
  assert.equal(withoutProtocol.protocol, "");
  // 自定义分隔符下同样能识别
  const [custom] = parseImport(`custom@example.com||pw||${clientId}||M.custom-token||protocol=imap_xoauth2`, "||");
  assert.equal(custom.protocol, "imap_xoauth2");
  assert.equal(custom.refreshToken, "M.custom-token");
});
