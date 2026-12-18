import { htmlToText, inlineCidImages, sanitizeMailHtml } from "./mail-html.js";

export const authority = "https://login.microsoftonline.com/consumers/oauth2/v2.0";
const graph = "https://graph.microsoft.com/v1.0";
const mailScope = "https://graph.microsoft.com/Mail.Read";
export const authorizationScope = `offline_access ${mailScope} https://graph.microsoft.com/User.Read`;

// 设备码授权用的公共客户端：Mozilla Thunderbird（第三方应用）。
// 不能用微软第一方应用（如 Azure CLI）：第一方应用靠预授权，个人用户无权同意未预授权的权限，
// 2026-11-18 实测在同意页被 invalid_request 拦下。Thunderbird 是普通第三方公共客户端，
// 用户可正常同意；它注册的权限是 outlook.office.com 的 IMAP 范围，所以设备码令牌走 IMAP 通道读信，
// 身份核验也改走 IMAP 登录本身（令牌与邮箱不符则 XOAUTH2 认证失败）。
// 令牌绑在这个应用上，账号本人可在微软账号的「应用和服务」页随时撤销。卖家号与自注册号都适用。
export const deviceClientId = "9e5f94bc-e8a4-4e73-b8be-63364c29d753";
export const deviceScope = "offline_access https://outlook.office.com/IMAP.AccessAsUser.All";
export const deviceVerificationUrl = "https://microsoft.com/link";

// 按令牌交换返回的实际授权范围决定取件通道：
// 只含 outlook.office.com（如商家号的 IMAP/POP/SMTP 授权）→ IMAP；其余（含 Graph）→ Graph。
export function channelForScope(scope) {
  if (typeof scope === "string" && scope.includes("outlook.office.com") && !scope.includes("graph.microsoft.com")) {
    return "imap";
  }
  return "graph";
}

export class AppError extends Error {
  constructor(status, message, code) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export function microsoft(fetcher = fetch) {
  async function request(url, options = {}) {
    let response;
    try {
      response = await fetcher(url, { ...options, redirect: "error", signal: AbortSignal.timeout(15000) });
    } catch {
      throw new AppError(503, "暂时无法连接微软，请稍后重试。", "unavailable");
    }
    if (response.status === 429 || response.status >= 500) {
      throw new AppError(503, "微软服务暂时不可用，请稍后重试。", "unavailable");
    }
    const data = await response.json().catch(() => null);
    return { response, data };
  }

  async function token(parameters) {
    const { response, data } = await request(`${authority}/token`, {
      method: "POST",
      body: new URLSearchParams(parameters)
    });
    if (response.ok && typeof data?.access_token === "string") return data;
    if (data?.error === "invalid_grant") {
      throw new AppError(409, "令牌已过期或已被撤销，请更换新的 Refresh Token。", "expired");
    }
    if (["interaction_required", "consent_required"].includes(data?.error)) {
      throw new AppError(409, "微软未接受这份授权。请检查 Client ID 和令牌是否匹配，或重新授权。", "reauthorize");
    }
    if (data?.error === "invalid_scope") throw new AppError(422, "这份授权无法用于 Graph 读取邮件。请用 Microsoft 重新授权。", "scope");
    if (["invalid_client", "unauthorized_client"].includes(data?.error)) {
      throw new AppError(422, "微软未接受应用凭据。请检查 Client ID 或应用配置。", "client");
    }
    throw new AppError(502, "微软未能发放访问令牌。", "upstream");
  }

  async function graphGet(endpoint, accessToken, query, prefer) {
    const headers = { Authorization: `Bearer ${accessToken}` };
    if (prefer) headers.Prefer = `outlook.body-content-type="${prefer}"`;
    const url = new URL(`${graph}${endpoint}`);
    url.search = new URLSearchParams(query);
    const { response, data } = await request(url, { headers });
    if (response.ok && data) return data;
    if (response.status === 401) throw new AppError(409, "访问令牌未被接受，请刷新或重新授权。", "access");
    if (response.status === 403) throw new AppError(422, "当前授权缺少读取权限，请用 Microsoft 重新授权。", "scope");
    if (response.status === 404) throw new AppError(404, "微软未找到这封邮件或邮箱文件夹。", "missing");
    throw new AppError(502, "微软暂时无法读取该邮箱。", "upstream");
  }

  function messageFields({ id, subject, from, receivedDateTime, bodyPreview }) {
    return {
      id, subject: subject || "（无主题）", sender: from?.emailAddress?.name || "未知发件人",
      address: from?.emailAddress?.address || "", receivedDateTime, snippet: bodyPreview || ""
    };
  }

  return {
    token,
    async deviceCode() {
      const { response, data } = await request(`${authority}/devicecode`, {
        method: "POST",
        body: new URLSearchParams({ client_id: deviceClientId, scope: deviceScope })
      });
      if (!response.ok || typeof data?.device_code !== "string" || typeof data?.user_code !== "string") {
        throw new AppError(502, "微软未能生成设备码，请稍后重试。", "upstream");
      }
      return {
        deviceCode: data.device_code, userCode: data.user_code,
        expiresIn: Number(data.expires_in) || 900, interval: Math.max(1, Number(data.interval) || 5)
      };
    },
    // 设备码轮询专用：待授权/限速不是异常，用 state 返回给上层决定继续等还是结束。
    async deviceToken(deviceCode) {
      let response;
      try {
        response = await fetcher(`${authority}/token`, {
          method: "POST", redirect: "error", signal: AbortSignal.timeout(15000),
          body: new URLSearchParams({
            grant_type: "urn:ietf:params:oauth:grant-type:device_code",
            client_id: deviceClientId, device_code: deviceCode
          })
        });
      } catch {
        throw new AppError(503, "暂时无法连接微软，请稍后重试。", "unavailable");
      }
      const data = await response.json().catch(() => null);
      if (response.ok && typeof data?.access_token === "string") return { state: "ok", token: data };
      switch (data?.error) {
        case "authorization_pending": return { state: "pending" };
        case "slow_down": return { state: "slow" };
        case "expired_token":
        case "code_expired": return { state: "expired" };
        case "access_denied":
        case "authorization_declined": return { state: "denied" };
        default: return { state: "error", code: typeof data?.error === "string" ? data.error : "upstream" };
      }
    },
    refresh(account, secret) {
      // 导入号不索要 Graph 范围：商家令牌通常只有 outlook.office.com 的 IMAP 授权，
      // 强行索要 Graph 会被微软拒绝。不传 scope 时微软按原授权范围发放令牌，
      // 再由 channelForScope 按返回的 scope 决定走 Graph 还是 IMAP。
      return token({
        grant_type: "refresh_token", client_id: account.clientId, refresh_token: account.refreshToken,
        ...(account.source === "microsoft" ? { scope: authorizationScope } : {}),
        ...(secret ? { client_secret: secret } : {})
      });
    },
    profile(accessToken) {
      return graphGet("/me", accessToken, { $select: "id,mail,userPrincipalName" });
    },
    async list(accessToken, folder) {
      const result = await graphGet(`/me/mailFolders/${folder}/messages`, accessToken, {
        $select: "id,subject,from,receivedDateTime,bodyPreview", $top: "30", $orderby: "receivedDateTime desc"
      });
      if (!Array.isArray(result.value)) throw new AppError(502, "微软返回了无法读取的邮件列表。", "upstream");
      return result.value.map(messageFields);
    },
    async message(accessToken, id) {
      // 正文按 HTML 取（还原阅读体验），附件随详情一并展开，用于把内嵌图片（cid）换成 data URI。
      const result = await graphGet(`/me/messages/${encodeURIComponent(id)}`, accessToken, {
        $select: "id,subject,from,receivedDateTime,bodyPreview,body",
        $expand: "attachments"
      }, "html");
      const rawHtml = result.body?.contentType === "html" ? result.body.content || "" : "";
      const body = result.body?.contentType === "text"
        ? result.body.content
        : rawHtml ? htmlToText(rawHtml) : result.bodyPreview || "";
      const inlineImages = (Array.isArray(result.attachments) ? result.attachments : [])
        .filter((attachment) => attachment?.isInline && attachment.contentId && typeof attachment.contentBytes === "string")
        .map((attachment) => ({
          contentId: attachment.contentId,
          contentType: attachment.contentType || "",
          content: Buffer.from(attachment.contentBytes, "base64")
        }));
      return {
        ...messageFields(result),
        body,
        bodyHtml: rawHtml ? sanitizeMailHtml(inlineCidImages(rawHtml, inlineImages)) : ""
      };
    }
  };
}
