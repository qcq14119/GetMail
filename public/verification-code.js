// 轻量验证码提取：只做正则检出，不做语义判断。
// 优先 XXX-XXX / XXX XXX 分组形式，其次 6 位纯数字，最后 4–8 位纯数字。
export function extractVerificationCode(...texts) {
  const text = texts.filter((value) => typeof value === "string").join("\n");
  if (!text) return "";
  const grouped = /(?<!\d)(\d{3})[- ](\d{3})(?!\d)/.exec(text);
  if (grouped) return grouped[1] + grouped[2];
  const plain = /(?<!\d)(\d{6})(?!\d)/.exec(text) || /(?<!\d)(\d{4,8})(?!\d)/.exec(text);
  return plain ? plain[1] : "";
}
