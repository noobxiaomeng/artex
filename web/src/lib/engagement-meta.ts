// 作战模式界面的纯函数层：盒型 / 暴露强度 / 类别的文案与配色、阶段状态、闸门统计。
// 无 React、无网络；模式定义本身只在后端一份（engagement 包），这里不放定义。

import type {
  EngagementBox,
  EngagementCategory,
  EngagementEvolution,
  EngagementExposure,
  EngagementGate,
  EngagementGateState,
  EngagementMode,
  EngagementProgress,
  EngagementStageState,
  TaskEngagement,
} from "@/lib/types";

// 盒型轨道：黑 → 灰 → 白+黑 → 白。
export const BOX_ORDER: readonly EngagementBox[] = ["black", "grey", "hybrid", "white"];

export interface BoxMeta {
  label: string;
  short: string;
  tone: string;
  description: string;
}

export const BOX_META: Record<EngagementBox, BoxMeta> = {
  black: {
    label: "纯黑盒",
    short: "黑盒",
    tone: "bg-slate-600 text-white border-slate-600",
    description: "零信息起步：只有域名/IP，靠外部行为推断一切。",
  },
  grey: {
    label: "灰盒",
    short: "灰盒",
    tone: "bg-amber-500/15 text-amber-700 dark:text-amber-400 border-amber-500/30",
    description: "已有凭据、配置片段或内部文档，可跳过部分侦察。",
  },
  hybrid: {
    label: "白加黑",
    short: "白+黑",
    tone: "bg-violet-500/15 text-violet-700 dark:text-violet-400 border-violet-500/30",
    description: "有源码但仍在真实环境验证：白盒定位、黑盒证伪，命中率最高。",
  },
  white: {
    label: "白盒",
    short: "白盒",
    tone: "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/30",
    description: "持有源码，可做数据流追踪与精确到行的验证。",
  },
};

export interface ExposureMeta {
  label: string;
  tone: string;
  hint: string;
}

export const EXPOSURE_META: Record<EngagementExposure, ExposureMeta> = {
  stealth: {
    label: "隐蔽",
    tone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400 border-emerald-500/30",
    hint: "限速、禁用爆破与大规模扫描，避免触发告警。",
  },
  balanced: {
    label: "均衡",
    tone: "bg-sky-500/15 text-sky-700 dark:text-sky-400 border-sky-500/30",
    hint: "默认限速，允许验证性请求，禁止破坏性操作。",
  },
  aggressive: {
    label: "激进",
    tone: "bg-red-500/15 text-red-700 dark:text-red-400 border-red-500/30",
    hint: "允许高频与爆破，仅在明确授权环境使用。",
  },
};

export const CATEGORY_META: Record<EngagementCategory, { label: string; tone: string }> = {
  bounty: { label: "漏洞赏金", tone: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400" },
  audit: { label: "白盒审计", tone: "bg-sky-500/15 text-sky-700 dark:text-sky-400" },
  offensive: { label: "攻击模拟", tone: "bg-red-500/15 text-red-700 dark:text-red-400" },
  compliance: { label: "合规评估", tone: "bg-amber-500/15 text-amber-700 dark:text-amber-400" },
  lab: { label: "靶场竞赛", tone: "bg-violet-500/15 text-violet-700 dark:text-violet-400" },
};

export const CATEGORY_ORDER: readonly EngagementCategory[] = ["bounty", "audit", "offensive", "compliance", "lab"];

export const GATE_KIND_LABEL: Record<EngagementGate["kind"], string> = {
  artifact: "产物",
  evidence: "证据",
  approval: "审批",
  signal: "信号",
};

export function boxRank(box: EngagementBox): number {
  return BOX_ORDER.indexOf(box);
}

/** 一个阶段在路线上的状态。done 以闸门为准；当前阶段之后的是待开始，之前却没走完的是「已越过」（采纳过回退的演进）。 */
export type StageStatus = "done" | "active" | "skipped" | "pending";

export const STAGE_STATUS_LABEL: Record<StageStatus, string> = {
  done: "已完成",
  active: "进行中",
  skipped: "已越过",
  pending: "待开始",
};

export const STAGE_STATUS_CLASS: Record<StageStatus, string> = {
  done: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  active: "bg-blue-500/15 text-blue-700 dark:text-blue-400",
  skipped: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  pending: "bg-muted text-muted-foreground",
};

export function stageStatus(stage: EngagementStageState, currentIndex: number, index: number): StageStatus {
  if (stage.done) return "done";
  if (index === currentIndex) return "active";
  return index < currentIndex ? "skipped" : "pending";
}

/** 整条路线的闸门进度：只数阻塞闸门（审批类不阻塞推进，不计入）。 */
export function countGates(progress: Pick<EngagementProgress, "stages">) {
  let passed = 0;
  let total = 0;
  for (const stage of progress.stages) {
    passed += stage.passed;
    total += stage.blocking;
  }
  return { passed, total, percent: total === 0 ? 0 : Math.round((passed / total) * 100) };
}

/** 一个闸门靠什么过：有数据条件的自动判定，能人工确认的可人工过，两样都占的都写出来。 */
export function gateSource(gate: Pick<EngagementGate, "when" | "manual">): string {
  if (gate.when && gate.manual) return "自动判定 · 可人工确认";
  if (gate.when) return "自动判定";
  if (gate.manual) return "人工确认";
  return "只读";
}

/**
 * 一个闸门现在的状态，四种。人工记录优先于数据条件：能人工确认的闸门，人可以先确认，
 * 也可以在数据条件已满足时明确取消（后端 Derive 的口径），所以「人工」有确认与取消两样。
 */
export type GateVerdict = "waiting" | "signal" | "manual" | "vetoed";

export const GATE_VERDICT_LABEL: Record<GateVerdict, string> = {
  waiting: "未通过",
  signal: "按数据通过",
  manual: "人工确认",
  vetoed: "人工取消",
};

export function gateVerdict(gate: Pick<EngagementGateState, "passed" | "by">): GateVerdict {
  if (gate.by === "manual") return gate.passed ? "manual" : "vetoed";
  return gate.passed ? "signal" : "waiting";
}

/**
 * 人工点一下闸门之后该发给后端的 passed：勾上是 true；取消勾选时，人工确认 / 人工取消的撤回记录
 * （null，回到按数据判定），按数据过的则是明确取消（false）。
 */
export function gateToggleValue(gate: Pick<EngagementGateState, "passed" | "by">, checked: boolean): boolean | null {
  if (checked) return true;
  return gate.by === "manual" ? null : false;
}

/** 能不能点：只有「可人工确认」的闸门。数据判定的结果对不可人工的闸门是只读的。 */
export function gateEditable(gate: Pick<EngagementGate, "manual">): boolean {
  return gate.manual;
}

/** 当前阶段还差什么：给「作战」页签一句下一步提示。 */
export function stageHint(progress: EngagementProgress): string {
  if (progress.all_done) return "闸门已全部通过，可以进入报告收尾。";
  const current = progress.stages[progress.current_index];
  if (!current) return "";
  const open = current.gates.filter((gate) => !gate.passed && gate.kind !== "approval");
  if (open.length === 0) return `「${current.name}」的阻塞闸门已齐，下一轮规划会按后续阶段推进。`;
  const manual = open.filter((gate) => gate.manual);
  if (manual.length === 0)
    return `还有 ${open.length} 个闸门等任务数据满足：${open.map((gate) => gate.label).join("、")}。`;
  return `还有 ${open.length} 个闸门未通过，其中 ${manual.length} 个可以人工确认：${manual.map((gate) => gate.label).join("、")}。`;
}

/** 采纳一条演进之后会发生什么，照规则逐项说明；不发生的也写明（换模式只记建议）。 */
export function evolutionEffect(
  rule: Pick<EngagementEvolution, "to_stage" | "to_box" | "to_mode" | "rationale">,
  mode: { stages: Array<{ id: string; name: string }> },
  modeName: (key: string) => string,
): string {
  const parts: string[] = [];
  if (rule.to_stage) {
    parts.push(`当前阶段改为「${mode.stages.find((stage) => stage.id === rule.to_stage)?.name ?? rule.to_stage}」`);
  }
  if (rule.to_box) parts.push(`盒型记为「${BOX_META[rule.to_box].label}」`);
  if (rule.to_mode) parts.push(`记下「建议转入 ${modeName(rule.to_mode)}」（本任务的模式不变，要换模式请另起任务）`);
  if (parts.length === 0) parts.push("只记一条演进记录");
  return `${parts.join("；")}。${rule.rationale}`;
}

/** 任务上只存了阶段 id；列表徽章要显示短名，得回模式定义里查。 */
export function modeStageShort(
  mode: { stages: Array<{ id: string; short: string }> } | undefined,
  stageId: string | undefined,
): string | undefined {
  if (!mode || !stageId) return undefined;
  return mode.stages.find((stage) => stage.id === stageId)?.short;
}

function stageListLooksRight(stages: unknown, listFields: string[]): boolean {
  return (
    Array.isArray(stages) &&
    stages.every((stage) => typeof stage?.id === "string" && listFields.every((field) => Array.isArray(stage?.[field])))
  );
}

/**
 * 接口给的是不是一份完整的模式定义。界面上到处直接读 stages / gates / fit，给个空对象就整页崩，
 * 所以在进状态之前挡一道（演示模式的兜底、后端出了新形状，都会在这里被认出来）。
 */
export function isEngagementMode(value: unknown): value is EngagementMode {
  if (typeof value !== "object" || value === null) return false;
  const mode = value as Partial<EngagementMode>;
  return (
    typeof mode.key === "string" &&
    typeof mode.name === "string" &&
    stageListLooksRight(mode.stages, ["gates", "actions", "deliverables"]) &&
    Array.isArray(mode.evolutions) &&
    Array.isArray(mode.constraints) &&
    Array.isArray(mode.fit) &&
    Array.isArray(mode.deliverables)
  );
}

/** 接口给的是不是一份完整的任务作战状态（理由同上）。 */
export function isTaskEngagement(value: unknown): value is TaskEngagement {
  if (typeof value !== "object" || value === null) return false;
  const state = value as Partial<TaskEngagement>;
  return (
    typeof state.mode === "string" &&
    typeof state.progress?.current_stage === "string" &&
    typeof state.progress?.current_index === "number" &&
    stageListLooksRight(state.progress.stages, ["gates"]) &&
    Array.isArray(state.evolutions) &&
    typeof state.manual_gates === "object" &&
    state.manual_gates !== null
  );
}
