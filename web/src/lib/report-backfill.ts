import type { ReportBackfillMode, ReportBackfillResult } from "./types";

// 「补写报告」三档的展示文案；与后端 server/finding_report_jobs.go 的
// reportBackfillMissing / Stale / All 一一对应，顺序即界面上菜单的顺序。
export interface ReportBackfillModeOption {
  value: ReportBackfillMode;
  label: string;
  description: string;
}

export const REPORT_BACKFILL_MODES: readonly ReportBackfillModeOption[] = [
  { value: "missing", label: "只补缺报告的", description: "没有任何详细报告的漏洞" },
  { value: "stale", label: "补过期的", description: "有报告，但比当前证据旧（会覆盖现有报告）" },
  { value: "all", label: "全部重写", description: "缺报告的和过期的都重写一遍" },
];

// 后端上限（finding_report_jobs.go:32 reportBackfillMax=100）；不传时后端默认只取 20
// （:31 reportBackfillDefault）。这里显式传满上限，让「全部重写」真的覆盖全部候选，
// 也让界面上的条数与实际入队数一致。
export const REPORT_BACKFILL_LIMIT = 100;

// 列表页的「未关联 / 任务已删除」哨兵值（findings-table.tsx 的 UNASSIGNED_TASK）；
// 后端只接受正整数 task_id，表达不了这个集合。
export const REPORT_BACKFILL_UNASSIGNED = "__unassigned__";

// 全部重写会覆盖已有报告，代价最大，必须二次确认；missing 是补缺、不覆盖，
// 直接发起即可。stale 也会覆盖过期报告，但按简报只对 all 强制确认。
export function reportBackfillNeedsConfirm(mode: ReportBackfillMode): boolean {
  return mode === "all";
}

export interface ReportBackfillRequest {
  body: { mode: ReportBackfillMode; limit: number; task_id?: number };
  /** 确认框 / 提示里说明这次覆盖哪个范围。 */
  scopeLabel: string;
  /**
   * 请求实际覆盖的范围比用户在筛选里选的大（「未关联」后端表达不了，只能落到全部任务）。
   * 这种静默放大必须在发起前告知，不能只在结果提示里补一句。
   */
  widened: boolean;
}

// 把列表页的档位 + 任务筛选翻译成后端请求。taskFilter 是 Select 的值：
// "all" = 不筛（用户自己选的就是全部任务）、UNASSIGNED 哨兵 = 后端表达不了
// （实际会落到全部任务，widened=true）、其余按正整数 id 收窄。
export function buildReportBackfillRequest(mode: ReportBackfillMode, taskFilter: string): ReportBackfillRequest {
  const body: ReportBackfillRequest["body"] = { mode, limit: REPORT_BACKFILL_LIMIT };
  if (taskFilter !== "all" && taskFilter !== REPORT_BACKFILL_UNASSIGNED) {
    const taskId = Number(taskFilter);
    if (Number.isInteger(taskId) && taskId > 0) {
      body.task_id = taskId;
      return { body, scopeLabel: `任务 #${taskId}`, widened: false };
    }
  }
  if (taskFilter === REPORT_BACKFILL_UNASSIGNED) {
    // 用「」而不是括号，避免和提示外层括号叠在一起。
    return { body, scopeLabel: `全部任务，「未关联」无法单独补写`, widened: true };
  }
  if (taskFilter !== "all") {
    // 既不是 all、不是哨兵、也不是正整数（只可能来自 localStorage 里的旧值）：
    // 请求会落到全部任务，同样是静默放大，必须标出来进二次确认。
    return { body, scopeLabel: "全部任务", widened: true };
  }
  return { body, scopeLabel: "全部任务", widened: false };
}

export type ReportBackfillClickPlan = { kind: "confirm"; scopeLabel: string } | { kind: "run"; scopeLabel: string };

// 点一个档位之后该做什么。要确认的两种情形：
//   1) mode=all —— 必然覆盖已有报告（简报要求）；
//   2) 请求范围被静默放大 —— 「未关联」筛选下后端只能对全部任务入队，
//      missing / stale 也会改写全库的过期报告，不确认就是先斩后奏。
export function planReportBackfillClick(mode: ReportBackfillMode, taskFilter: string): ReportBackfillClickPlan {
  const { scopeLabel, widened } = buildReportBackfillRequest(mode, taskFilter);
  if (reportBackfillNeedsConfirm(mode) || widened) return { kind: "confirm", scopeLabel };
  return { kind: "run", scopeLabel };
}

export type ReportBackfillNoticeLevel = "success" | "warning" | "info";

export interface ReportBackfillSummary {
  success: number;
  failed: number;
  skipped: number;
  level: ReportBackfillNoticeLevel;
  summary: string;
  /** 逐项跳过 / 失败原因，交给 toast 的 description 展示；没有就为 null。 */
  reasons: string | null;
}

// 后端只返回聚合计数，不返回逐条原因（见 finding_report_jobs.go 的 reportBacklogResult）。
// 这里把计数翻译成一行人能看懂的提示：成功 = started（已入队，不是已写完），
// 失败 = rejected，其余（已在补写 / SRC 低危跳过 / 无节点）都算「跳过」并在原因里逐项列出。
// 演示模式等缺字段时按 0 兜底，绝不把 undefined 显示给人。
export function summarizeReportBackfill(
  result: Partial<ReportBackfillResult> | null | undefined,
  scopeLabel?: string,
): ReportBackfillSummary {
  const success = result?.started ?? 0;
  const failed = result?.rejected ?? 0;
  const alreadyRunning = result?.already_running ?? 0;
  const skippedLowSrc = result?.skipped_low_src ?? 0;
  const skippedNoNode = result?.skipped_no_node ?? 0;
  const skipped = alreadyRunning + skippedLowSrc + skippedNoNode;

  const reasons: string[] = [];
  if (failed > 0) reasons.push(`${failed} 条未能入队（服务在停止、任务未配置 LLM，或漏洞刚被删）`);
  if (alreadyRunning > 0) reasons.push(`${alreadyRunning} 条已在补写中，未重复入队`);
  if (skippedLowSrc > 0) reasons.push(`${skippedLowSrc} 条 SRC 低危漏洞默认不补写`);
  if (skippedNoNode > 0) reasons.push(`${skippedNoNode} 条没有探索节点，无从补写`);

  let level: ReportBackfillNoticeLevel = "info";
  if (failed > 0) level = "warning";
  else if (success > 0) level = "success";

  // 范围只出现一次、不用外层括号包住（scopeLabel 自己可能带括号），避免嵌套括号。
  const scope = scopeLabel ? `；范围：${scopeLabel}` : "";
  let summary: string;
  if (success === 0 && failed === 0) {
    // 全零 / 全跳过要分开说：有跳过项时不能说「没有需要补写的漏洞」，
    // 那和 description 里的「N 条已在补写中」自相矛盾。
    summary = skipped > 0 ? `没有新入队，${skipped} 条已跳过${scope}` : `没有需要补写的漏洞${scope}`;
  } else {
    summary = `已入队 ${success} 条，失败 ${failed} 条${scope}（进度看漏洞详情）`;
  }

  return {
    success,
    failed,
    skipped,
    level,
    summary,
    reasons: reasons.length ? reasons.join("；") : null,
  };
}
