import { ImapFlow } from "imapflow";
import { simpleParser } from "mailparser";
import { AppError } from "./microsoft.js";
import { htmlToText, inlineCidImages, sanitizeMailHtml } from "./mail-html.js";

const host = "outlook.office365.com";
const listLimit = 30;
const snippetSourceBytes = 48 * 1024;

export function snippetFromText(text) {
  return (text || "").replace(/\s+/g, " ").trim().slice(0, 140);
}

// 把一封原始邮件（Buffer/string）解析成与 Graph 路径一致的字段结构（不含 id）。
// html 为原始 HTML 正文（未清洗，清洗在详情返回前做）；attachments 为 mailparser 的附件列表（含 contentId/content）。
export async function parseMessageSource(source) {
  const parsed = await simpleParser(source);
  const from = parsed.from?.value?.[0] || {};
  let text = parsed.text || "";
  if (!text && parsed.html) text = htmlToText(parsed.html);
  return {
    subject: parsed.subject || "（无主题）",
    sender: from.name || "未知发件人",
    address: from.address || "",
    receivedDateTime: parsed.date ? parsed.date.toISOString() : "",
    text,
    html: parsed.html || "",
    attachments: parsed.attachments || []
  };
}

function envelopeFields(envelope, uid) {
  const from = envelope?.from?.[0] || {};
  return {
    id: String(uid),
    subject: envelope?.subject || "（无主题）",
    sender: from.name || "未知发件人",
    address: from.address || "",
    receivedDateTime: envelope?.date ? new Date(envelope.date).toISOString() : ""
  };
}

function mapError(error) {
  if (error instanceof AppError) return error;
  if (error?.authenticationFailed) {
    return new AppError(409, "IMAP 登录被拒绝，请重新验证令牌。", "access");
  }
  return new AppError(502, "微软暂时无法读取该邮箱。", "upstream");
}

export function imapMail() {
  async function connect(email, accessToken) {
    // 新同意的授权下发到微软各个 IMAP 前端有延迟，刚发的令牌登录会间歇被拒（同一令牌一分钟内一成一败）；
    // 认证失败时换新连接短暂重试几次骑过去，真死的令牌无非多花几秒。
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const client = new ImapFlow({
        host, port: 993, secure: true,
        auth: { user: email, accessToken },
        logger: false,
        connectionTimeout: 15_000,
        greetingTimeout: 15_000,
        socketTimeout: 45_000
      });
      client.on("error", () => {});
      try {
        await client.connect();
        return client;
      } catch (error) {
        try { client.close(); } catch { /* 已失败的连接无需清理 */ }
        if (!error?.authenticationFailed) {
          throw new AppError(503, "暂时无法连接 Outlook 邮箱服务器，请稍后重试。", "unavailable");
        }
        if (attempt === 2) {
          throw new AppError(409, "IMAP 登录被拒绝，请重新验证令牌。", "access");
        }
        await new Promise((resolve) => setTimeout(resolve, 1500));
      }
    }
    throw new AppError(409, "IMAP 登录被拒绝，请重新验证令牌。", "access");
  }

  async function folderPath(client, folder) {
    if (folder === "inbox") return "INBOX";
    const boxes = await client.list();
    const junk = boxes.find((box) => box.specialUse === "\\Junk") ||
      boxes.find((box) => /^(junk|junk email|junk e-mail|spam|bulk mail)$/i.test(box.name || "")) ||
      boxes.find((box) => box.path === "Junk");
    if (!junk) throw new AppError(404, "微软未找到这封邮件或邮箱文件夹。", "missing");
    return junk.path;
  }

  async function withMailbox(email, accessToken, folder, run) {
    const client = await connect(email, accessToken);
    try {
      const path = await folderPath(client, folder);
      const lock = await client.getMailboxLock(path, { readonly: true });
      try {
        return await run(client);
      } finally {
        lock.release();
      }
    } catch (error) {
      throw mapError(error);
    } finally {
      await client.logout().catch(() => client.close());
    }
  }

  return {
    // folder: "inbox" | "junk"，返回最近 30 封，与 Graph list 相同的字段结构。
    async list(accessToken, email, folder) {
      return withMailbox(email, accessToken, folder, async (client) => {
        const exists = client.mailbox?.exists || 0;
        if (!exists) return [];
        const start = Math.max(1, exists - listLimit + 1);
        const messages = [];
        for await (const message of client.fetch(`${start}:${exists}`, {
          uid: true, envelope: true, source: { maxLength: snippetSourceBytes }
        })) {
          let snippet = "";
          if (message.source) {
            try {
              snippet = snippetFromText((await parseMessageSource(message.source)).text);
            } catch { /* 截断的原文可能无法完整解析，摘要留空即可 */ }
          }
          messages.push({ ...envelopeFields(message.envelope, message.uid), snippet });
        }
        return messages.reverse();
      });
    },
    async message(accessToken, email, folder, uid) {
      return withMailbox(email, accessToken, folder, async (client) => {
        const found = await client.fetchOne(String(uid), { source: true }, { uid: true });
        if (!found) throw new AppError(404, "微软未找到这封邮件或邮箱文件夹。", "missing");
        const parsed = await parseMessageSource(found.source);
        return {
          id: String(uid),
          subject: parsed.subject,
          sender: parsed.sender,
          address: parsed.address,
          receivedDateTime: parsed.receivedDateTime,
          snippet: snippetFromText(parsed.text),
          body: parsed.text,
          bodyHtml: parsed.html ? sanitizeMailHtml(inlineCidImages(parsed.html, parsed.attachments)) : ""
        };
      });
    }
  };
}
