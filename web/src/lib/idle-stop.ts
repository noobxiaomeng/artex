// 空转止损（设置页「Agent 行为」）：判据是「有没有写回」，判定与收尾都在服务端
// （agent/idlestop.go、server/engine_idle.go）。这里只收拢设置值与界面输入之间的换算。

/** 服务端没设过时回显的默认值：worker 连续 5 次工具调用没写回；任务连续 3 小时没写回。 */
export const IDLE_STOP_DEFAULT_ROUNDS = 5;
export const IDLE_STOP_DEFAULT_SECONDS = 10800;
/** 服务端接受的边界：轮数 0–100；任务时长为 0（关）或不小于 5 分钟。 */
export const IDLE_STOP_MAX_ROUNDS = 100;
export const IDLE_STOP_MIN_MINUTES = 5;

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

/** 服务端回显的轮数归到 0–100（负数当 0 = 关）；缺失或不认识的回落默认值。 */
export function idleStopRounds(value: unknown): number {
  const rounds = integer(value);
  if (rounds === null) {
    return IDLE_STOP_DEFAULT_ROUNDS;
  }
  return Math.min(Math.max(rounds, 0), IDLE_STOP_MAX_ROUNDS);
}

/** 服务端回显的秒数换成界面上的整分钟（0 = 关）；缺失或不认识的回落默认值。 */
export function idleStopMinutes(value: unknown): number {
  const seconds = integer(value);
  if (seconds === null) {
    return IDLE_STOP_DEFAULT_SECONDS / 60;
  }
  return seconds <= 0 ? 0 : Math.round(seconds / 60);
}

/** 界面上填的轮数：0–100 的整数；填得不对返回 null（让调用方提示）。 */
export function idleStopRoundsFromInput(input: string | number): number | null {
  const rounds = integer(input);
  if (rounds === null || rounds < 0 || rounds > IDLE_STOP_MAX_ROUNDS) {
    return null;
  }
  return rounds;
}

/** 界面上填的分钟换成秒：0 = 关；不小于 5 分钟的正整数乘 60；填得不对返回 null。 */
export function idleStopSecondsFromMinutes(input: string | number): number | null {
  const minutes = integer(input);
  if (minutes === null || (minutes !== 0 && minutes < IDLE_STOP_MIN_MINUTES)) {
    return null;
  }
  return minutes * 60;
}
