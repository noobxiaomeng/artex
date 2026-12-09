// 任务计划「星期」多选的纯逻辑：1=周一 … 7=周日，与后端 schedules 的口径一致。
//
// 这里单独成模块是为了能被 node --test 直接调用：原来的受控输入框把 value 回填成 weekdays.join(",")、
// onChange 又 split(",").map(Number).filter(1..7)，逐键输入时刚敲的逗号被立刻吞掉、多位数被整体丢弃，
// 键盘根本构造不出任何多日列表（默认 [6,7] 上敲「,」+数字还会静默变成单日）。

export const WEEKDAY_LABELS = ["周一", "周二", "周三", "周四", "周五", "周六", "周日"] as const;

/** 归一：只留 1..7 的整数，去重并按升序排。 */
export function normalizeWeekdays(days: readonly number[]): number[] {
  const out = new Set<number>();
  for (const day of days) {
    if (Number.isInteger(day) && day >= 1 && day <= 7) out.add(day);
  }
  return [...out].sort((a, b) => a - b);
}

/** 勾选 / 取消一天，返回新的升序列表；越界的值不改变列表。 */
export function toggleWeekday(current: readonly number[], day: number): number[] {
  const days = new Set(normalizeWeekdays(current));
  if (!Number.isInteger(day) || day < 1 || day > 7) return [...days].sort((a, b) => a - b);
  if (days.has(day)) {
    days.delete(day);
  } else {
    days.add(day);
  }
  return [...days].sort((a, b) => a - b);
}
