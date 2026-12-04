/**
 * 维度覆盖矩阵（资产 × 打法）的前端形态与展示辅助。
 * 口径以服务端为准（agent/coverage_matrix.go、agent/reflection.go）：格子状态六个，
 * 「未测」只说明还没有人去看，不等于有漏洞。
 */

export type CoverageStatus = "untested" | "open" | "running" | "done" | "zero_yield" | "finding";

export const COVERAGE_STATUSES: readonly CoverageStatus[] = [
  "untested",
  "open",
  "running",
  "done",
  "zero_yield",
  "finding",
];

export const COVERAGE_STATUS_LABEL: Record<CoverageStatus, string> = {
  untested: "未测",
  open: "待跑",
  running: "在跑",
  done: "有产出",
  zero_yield: "零产出",
  finding: "有漏洞",
};

/** 六个状态各一种固定写法（配色不走外部传进来的类名）。 */
export const COVERAGE_STATUS_CLASS: Record<CoverageStatus, string> = {
  untested: "text-muted-foreground",
  open: "text-foreground",
  running: "text-blue-600 dark:text-blue-400",
  done: "text-emerald-600 dark:text-emerald-400",
  zero_yield: "text-amber-600 dark:text-amber-400",
  finding: "font-medium text-destructive",
};

export interface CoverageCounts {
  total: number;
  untested: number;
  open: number;
  running: number;
  done: number;
  zero_yield: number;
  finding: number;
}

export interface CoverageCell extends CoverageCounts {
  asset_type: string;
  dimension: string;
  samples?: string[];
}

export interface CoverageDimensionRow extends CoverageCounts {
  dimension: string;
  label: string;
}

export interface CoverageGap {
  dimension: string;
  label: string;
  asset_type: string;
  untested: number;
  samples?: string[];
  score: number;
}

export interface CoverageDimensionInfo {
  id: string;
  label: string;
  active: boolean;
}

/** 一条终态反思（服务端 agent.CompactReflections 的形态）。 */
export interface CoverageReflection {
  intent_id: number;
  dimension: string;
  label?: string;
  state: string;
  reason?: string;
  lesson: string;
  wrote?: { intelligence: number; facts: number; assets: number; findings: number };
  tool_calls?: number;
  tool_errors?: number;
  yield?: number;
  recorded_at?: string;
}

/** GET /api/tasks/{id}/coverage-matrix 的返回。enabled=false 时矩阵各列表为空，反思照给。 */
export interface CoverageMatrixData {
  enabled: boolean;
  note?: string;
  dimensions?: CoverageDimensionInfo[] | null;
  reflections?: CoverageReflection[] | null;
  assets: number;
  tested: number;
  in_progress: number;
  untested_assets: number;
  findings: number;
  cells?: CoverageCell[] | null;
  by_dimension?: CoverageDimensionRow[] | null;
  top_gaps?: CoverageGap[] | null;
}

export const ASSET_TYPE_LABEL: Record<string, string> = {
  company: "公司",
  root_domain: "根域名",
  subdomain: "子域名",
  ip: "IP",
  service: "服务",
  app: "应用",
  endpoint: "接口",
};

/** 与服务端 agent.reflectionReasons 同一套说法。 */
export const COVERAGE_REASON_LABEL: Record<string, string> = {
  completed: "模型正常收尾",
  max_turns: "步数到上限",
  timeout: "运行超时",
  budget: "预算用尽",
  task_settling: "任务收尾",
  task_done: "任务已结束",
  killed: "被规划者终止",
  refused: "模型连续拒答",
  llm_quota_exhausted: "模型额度耗尽",
  model_error: "模型调用失败",
};

function emptyRow(dimension: string, label: string): CoverageDimensionRow {
  return {
    dimension,
    label,
    total: 0,
    untested: 0,
    open: 0,
    running: 0,
    done: 0,
    zero_yield: 0,
    finding: 0,
  };
}

/** 表格的行：按服务端给的维度目录排；目录里有、汇总里没有的维度补零行。 */
export function coverageDimensionRows(data: CoverageMatrixData): CoverageDimensionRow[] {
  const byID = new Map((data.by_dimension ?? []).map((row) => [row.dimension, row]));
  return (data.dimensions ?? []).map((info) => byID.get(info.id) ?? emptyRow(info.id, info.label));
}

/** 标题里的一句话：资产层的三个数。 */
export function coverageHeadline(data: CoverageMatrixData): string {
  return `${data.assets} 个资产：已测 ${data.tested}、进行中 ${data.in_progress}、未测 ${data.untested_assets}`;
}

/** 缺口一句话：维度 × 资产类型、未测数、样本（样本少于未测数时带「等」）。 */
export function gapText(gap: CoverageGap): string {
  const samples = gap.samples ?? [];
  let text = `${gap.label} × ${ASSET_TYPE_LABEL[gap.asset_type] ?? gap.asset_type}：${gap.untested} 个未测`;
  if (samples.length > 0) {
    text += `：${samples.join("、")}${samples.length < gap.untested ? " 等" : ""}`;
  }
  return text;
}

/** 反思一行：意图号、维度、终态、原因、教训；不认识的维度 / 终态 / 原因原样显示。 */
export function reflectionLine(r: CoverageReflection): string {
  const dimension = r.label ?? (r.dimension === "other" ? "未分类" : r.dimension);
  const reason = r.reason ? `（${COVERAGE_REASON_LABEL[r.reason] ?? r.reason}）` : "";
  return `#${r.intent_id} ${dimension} · ${r.state}${reason}：${r.lesson}`;
}
