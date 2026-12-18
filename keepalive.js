// 保活：导入号与自授权号的 refresh_token 长期不用会被微软回收。
// 打开邮箱取件时令牌交换已自动轮换并落盘（见 index.js refreshAccount），
// 保活只补上「没人打开的邮箱」：到期后逐个强制续期 + 读一次收件箱验证。
export const keepAliveIntervalOptions = [3, 7, 14, 30];

export function normalizeKeepAlive(raw) {
  const days = Number(raw?.intervalDays);
  return {
    enabled: raw?.enabled !== false,
    intervalDays: keepAliveIntervalOptions.includes(days) ? days : 7
  };
}

// 到期判定看最近一次成功触达：取件验证（checkedAt）与保活（lastKeepAliveAt）取较晚者。
export function keepAliveDue(account, now, intervalDays) {
  if (!account?.refreshToken || !account?.clientId) return false;
  const last = Math.max(account.checkedAt || 0, account.lastKeepAliveAt || 0);
  return now - last >= intervalDays * 86_400_000;
}
