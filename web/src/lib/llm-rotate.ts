import type { TaskLLMResolution } from "./types";

// 全员轮转开着的时候，一个角色的请求由任务链（或轮询链）上多个配置轮流应答，
// 界面上不能再把某一个配置写成「当前配置」。这里收拢三处标识的口径。

/** 轮流的配置：两个及以上才算轮转，否则 null（没什么可转就说回当前配置）。 */
export function rotatingNames(r: { rotating?: string[] | null }): string[] | null {
  return r.rotating && r.rotating.length > 1 ? r.rotating : null;
}

/** 会话标识上显示的字：轮转时是「轮转 ×N」，否则是配置名。 */
export function resolutionBadgeLabel(r: TaskLLMResolution): string {
  const names = rotatingNames(r);
  if (names) return `轮转 ×${names.length}`;
  return r.name || r.model || "未命名配置";
}

/** 悬停提示与无障碍名称里的完整说法：列出轮流应答的配置，再带模型。 */
export function resolutionBadgeTitle(r: TaskLLMResolution): string {
  const names = rotatingNames(r);
  const head = names ? `全员轮转：${names.join(" / ")}` : r.name || r.model || "未命名配置";
  return [head, r.model].filter(Boolean).join(" / ");
}

/**
 * 任务页头部的字：链耗尽 > 轮转 > fallback（当前配置名 / 跟随默认配置）。
 * 不带个数：头部这份名单只在打开页面和链变动时取，成员额度耗尽后会晚一步。
 */
export function taskHeadLabel(opts: { exhausted: boolean; rotating: string[] | null; fallback: string }): string {
  if (opts.exhausted) return "配置链已耗尽";
  if (opts.rotating && opts.rotating.length > 1) return "全员轮转";
  return opts.fallback;
}
