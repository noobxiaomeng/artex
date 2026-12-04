// 预算网关（设置页「Agent 行为」、任务概览页「预算」）：token 与调用数两项限额、任务级与意图级各一份，
// 到 80% 提醒、到 100% 收尾；判定与收尾都在服务端（agent/budget.go、server/engine_budget.go）。
// 这里只收拢设置值与界面输入之间的换算，以及预算行的文字——口径与服务端保持一致。

/** 服务端接受的边界（server/engine_budget.go）：token 上限 1 万亿、调用数上限 1 亿；0 = 不限。 */
export const BUDGET_MAX_TOKENS = 1_000_000_000_000;
export const BUDGET_MAX_CALLS = 100_000_000;
/** 服务端过线提醒的位置（百分比）。 */
export const BUDGET_WARN_PERCENT = 80;
/** token 限额在输入框里以「万」为单位（动辄上亿，按个位填太长）。 */
export const BUDGET_WAN = 10_000;

/** 把服务端的值或输入框里的字读成整数；不是整数（空串、小数、文字、缺失）返回 null。 */
function integer(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isInteger(value) ? value : null;
  }
  if (typeof value !== "string") {
    return null;
  }
  const text = value.trim();
  return /^-?\d+$/.test(text) ? Number(text) : null;
}

/** 服务端回显的限额归到 0 到上限之间（负数当 0 = 不限）；缺失或不认识的当 0。 */
export function budgetLimit(value: unknown, max: number): number {
  const limit = integer(value);
  if (limit === null) {
    return 0;
  }
  return Math.min(Math.max(limit, 0), max);
}

/** 服务端回显的 token 限额换成输入框里的「万」，取最近的万；0 还是 0。 */
export function budgetWanFromTokens(value: unknown): number {
  const tokens = budgetLimit(value, BUDGET_MAX_TOKENS);
  return Math.round(tokens / BUDGET_WAN);
}

/** 输入框里的「万」换成 token：0（不限）到 1 万亿的整数；填得不对返回 null（让调用方提示）。 */
export function budgetTokensFromWan(input: string | number): number | null {
  const wan = integer(input);
  if (wan === null || wan < 0 || wan > BUDGET_MAX_TOKENS / BUDGET_WAN) {
    return null;
  }
  return wan * BUDGET_WAN;
}

/** 输入框里的调用数：0（不限）到 1 亿的整数；填得不对返回 null。 */
export function budgetCallsFromInput(input: string | number): number | null {
  const calls = integer(input);
  if (calls === null || calls < 0 || calls > BUDGET_MAX_CALLS) {
    return null;
  }
  return calls;
}

/** 已用占上限的整数百分比：向下取整，花了就是 1% 起，封顶 100%；没有上限或没花是 0。 */
export function budgetPercent(used: number, limit: number): number {
  if (limit <= 0 || used <= 0) {
    return 0;
  }
  return Math.min(Math.max(Math.floor((used * 100) / limit), 1), 100);
}

export type BudgetState = "ok" | "warn" | "exhausted";

/** 按已用与上限判位置（与服务端同一个口径）；没有上限恒为 ok。 */
export function budgetLevel(used: number, limit: number): BudgetState {
  if (limit <= 0) {
    return "ok";
  }
  if (used >= limit) {
    return "exhausted";
  }
  return used * 100 >= limit * BUDGET_WARN_PERCENT ? "warn" : "ok";
}

/** 千分位（9,865）。 */
export function budgetCountText(n: number): string {
  return Math.trunc(n).toLocaleString("en-US");
}

/** 万以下保留一位小数（6.2 亿），整的去掉小数（10 亿），往上取整（6200 万）——与服务端 budgetUnitText 一致。 */
function budgetUnitText(value: number, unit: string): string {
  const text = value < 1000 ? value.toFixed(1) : value.toFixed(0);
  return `${text.endsWith(".0") ? text.slice(0, -2) : text} ${unit}`;
}

/** token 数写成给人看的：万以下用千分位，往上用「万」「亿」（与服务端 budgetTokenText 同一套）。 */
export function budgetTokenText(n: number): string {
  if (n < 10_000) {
    return budgetCountText(n);
  }
  if (n < 100_000_000) {
    return budgetUnitText(n / 10_000, "万");
  }
  return budgetUnitText(n / 100_000_000, "亿");
}

/** 秒数写成「10 分钟」「1 小时 30 分」：按分钟取整，与服务端的写法一致；不足一分钟单独说。 */
export function budgetDurationText(seconds: number): string {
  if (seconds <= 0) {
    return "0 分钟";
  }
  if (seconds < 60) {
    return "不足 1 分钟";
  }
  const minutes = Math.round(seconds / 60);
  const hours = Math.floor(minutes / 60);
  return hours > 0 ? `${hours} 小时 ${minutes % 60} 分` : `${minutes} 分钟`;
}
