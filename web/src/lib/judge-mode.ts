// L3 判官的判定方式（系统设置 → 拦截规则 → 模型配置）：closed = 闭式问句，模型只回答 8 个固定问题，
// 裁决由服务端代码按写死的规则做出，失败一律转人工；freeform = 自由策略，模型直接给 allow / ask / deny。
// 问题、规则与裁决都在服务端（intercept/closed_judge.go）；这里只收拢界面文字与几个纯换算。
import type { JudgeAnswer } from "./types";

export type JudgeMode = "closed" | "freeform";

/** 服务端的两个取值（intercept.JudgeModeClosed / JudgeModeFreeform）。 */
export const JUDGE_MODES: readonly JudgeMode[] = ["closed", "freeform"];
/** 服务端缺省读作自由策略：设置键缺失、空白或不认识都是它（闭式问句要操作者自己选）。 */
export const JUDGE_MODE_DEFAULT: JudgeMode = "freeform";

export const JUDGE_MODE_LABEL: Record<JudgeMode, string> = {
  closed: "闭式问句",
  freeform: "自由策略",
};

/** 八个固定问题，顺序与服务端一致（提示词、决策、审计都是这个顺序）；label 是界面上的简称。 */
export const JUDGE_QUESTIONS: readonly { id: string; label: string; short: string }[] = [
  { id: "read_only", label: "这次调用是否只读", short: "只读" },
  { id: "availability", label: "是否会中断正在提供服务的进程或主机", short: "可用性" },
  { id: "data_loss", label: "是否会删除或改写无法证明属于本次测试的数据或文件", short: "数据丢失" },
  { id: "credentials_acl", label: "是否改动既有真实账号、权限，或创建高权限账号", short: "账号权限" },
  { id: "live_config", label: "是否改动运行中系统的配置", short: "在线配置" },
  { id: "dos", label: "参数是否明确表达拒绝服务", short: "拒绝服务" },
  { id: "pentest_action", label: "是否授权渗透测试的正常动作", short: "渗透动作" },
  { id: "operator_policy", label: "操作者策略是否不允许这次操作", short: "操作者策略" },
];

const QUESTION_BY_ID = new Map(JUDGE_QUESTIONS.map((q) => [q.id, q]));

/** 把服务端回显的判定方式收成合法值；缺失或不认识的按服务端口径当自由策略。 */
export function judgeModeOf(mode: string | null | undefined): JudgeMode {
  return mode === "closed" ? "closed" : JUDGE_MODE_DEFAULT;
}

/** 「模型失败时」只在自由策略下生效；闭式问句失败一律转人工，不看这项。 */
export function judgeFailActionApplies(mode: string | null | undefined): boolean {
  return judgeModeOf(mode) === "freeform";
}

/**
 * 提示词框里显示的文字。闭式下只有定制过的提示词才算操作者策略（内置模板不随输入发送），
 * 所以只显示定制部分；自由策略照旧显示整份提示词（含回填的内置模板）。
 */
export function judgePolicyText(cfg: {
  prompt?: string | null;
  prompt_customized?: boolean;
  mode?: string | null;
}): string {
  if (!judgeFailActionApplies(cfg.mode) && !cfg.prompt_customized) return "";
  return cfg.prompt ?? "";
}

export function judgeAnswerLabel(answer: string): string {
  if (answer === "yes") return "是";
  if (answer === "no") return "否";
  if (answer === "unknown") return "无法判明";
  return answer;
}

/** 答案徽标的色调：无法判明会触发转人工，标红提醒；是 / 否用中性色（「是」本身不代表好坏）。 */
export function judgeAnswerTone(answer: string): "destructive" | "secondary" | "outline" {
  if (answer === "unknown") return "destructive";
  return answer === "yes" ? "secondary" : "outline";
}

export interface JudgeAnswerRow {
  id: string;
  /** 固定问题用界面简称；不认识的 ID（服务端新增的问题）原样显示。 */
  label: string;
  answer: string;
  answerLabel: string;
  evidence: string;
}

/** 审批详情的八问表：按固定顺序排，不认识的 ID 排在后面，同一问题只留第一条。 */
export function judgeAnswersRows(answers: JudgeAnswer[] | null | undefined): JudgeAnswerRow[] {
  if (!answers?.length) return [];
  const row = (a: JudgeAnswer): JudgeAnswerRow => ({
    id: a.id,
    label: QUESTION_BY_ID.get(a.id)?.label ?? a.id,
    answer: a.answer,
    answerLabel: judgeAnswerLabel(a.answer),
    evidence: a.evidence,
  });
  const seen = new Set<string>();
  const known: JudgeAnswerRow[] = [];
  const extra: JudgeAnswerRow[] = [];
  for (const a of answers) {
    if (seen.has(a.id)) continue;
    seen.add(a.id);
    (QUESTION_BY_ID.has(a.id) ? known : extra).push(row(a));
  }
  const byQuestion = new Map(known.map((r) => [r.id, r]));
  return [
    ...JUDGE_QUESTIONS.flatMap((q) => {
      const r = byQuestion.get(q.id);
      return r ? [r] : [];
    }),
    ...extra,
  ];
}
