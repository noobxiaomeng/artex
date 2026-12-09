// 登录失败时给用户看的文案。
//
// api.ts 把 401 提前转成 Error("未授权")（不带 status），所以走到这里的 401 已经
// 没有状态码了；剩下带状态码的是后端明确说明的情形：429 限流、503 数据源不可用、
// 403 密码未初始化。这几种用户能自己处理，原样显示后端 message；其余（含密码错）
// 一律按「用户名或密码错误」处理，不把后端细节透出来。
const PASSTHROUGH_STATUSES = new Set([403, 429, 503]);

export function loginErrorMessage(err: unknown): string {
  const status = typeof err === "object" && err !== null ? (err as { status?: unknown }).status : undefined;
  const message = err instanceof Error ? err.message.trim() : "";
  if (typeof status === "number" && PASSTHROUGH_STATUSES.has(status) && message) return message;
  return "用户名或密码错误";
}
