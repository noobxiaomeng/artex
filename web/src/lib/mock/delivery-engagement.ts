// 演示模式里「交付内容 / 交付报告 / 作战模式」三类接口的 mock。
// 真实逻辑都在后端（report 包、engagement 包）；这里只求响应形状一致、新页面在演示模式下能点通：
// 交付内容从演示漏洞的报告文本现推，人工修改只存内存，不落盘。
//
// 不 import ../api：这个文件会经 handler 被 node 测试加载，而 api.ts 依赖浏览器与路径别名。

import type {
  DeliveryDoc,
  DeliveryFinding,
  DeliveryOverride,
  DeliveryProblem,
  DeliverySection,
  EngagementEvolution,
  EngagementGateState,
  EngagementMeta,
  EngagementMode,
  EngagementModesResponse,
  EngagementProgress,
  EngagementStageState,
  Finding,
  FindingDeliveryResponse,
  FindingReportStatus,
  FindingReproduction,
  GenerateReportResponse,
  ReportBackfillMode,
  ReportBackfillResult,
  ReportDetail,
  ReportListResponse,
  ReportRecord,
  ReproductionStep,
  ReproductionTrafficRef,
  Severity,
  Task,
  TaskEngagement,
} from "../types";
import snapshot from "./engagement-modes-snapshot.json";

/** 演示模式里冒充 HTTP 错误：带状态码，界面照真接口的方式按状态码判断（404 不存在 / 422 被拦下）。 */
export class MockHttpError extends Error {
  readonly status: number;
  readonly body: unknown;
  constructor(status: number, message: string, body: unknown = null) {
    super(message);
    this.name = "MockHttpError";
    this.status = status;
    this.body = body;
  }
}

// 演示数据是手写的夹具，字段未必齐：这里读漏洞的函数一律按「可能缺」读。
type DemoFinding = Partial<Omit<Finding, "id">> & Pick<Finding, "id">;

// ── 作战模式 ──────────────────────────────────────────────────────────────────
// 定义是后端 /api/engagement/modes 在 2026-11-30 的一份快照（含按默认档位生成的作战简报）。
// 后端的定义变了要重新导出这份快照；只影响演示模式。

interface ModeSnapshot extends Omit<EngagementMode, "brief"> {
  brief?: string;
}

const MODES = (snapshot as unknown as { modes: ModeSnapshot[] }).modes;
const META = (snapshot as unknown as { meta: EngagementMeta }).meta;

function clone<T>(value: T): T {
  return structuredClone(value);
}

/** 列表接口不带作战简报（与后端一致，简报只在详情接口给）。 */
export function mockEngagementModes(): EngagementModesResponse {
  return {
    modes: MODES.map((mode) => {
      const { brief: _brief, ...rest } = mode;
      return clone(rest);
    }),
    meta: clone(META),
  };
}

export function mockEngagementMode(key: string): EngagementMode {
  const mode = MODES.find((item) => item.key === key);
  if (!mode) throw new MockHttpError(404, `未知作战模式：${key}`);
  return clone(mode) as EngagementMode;
}

// ── 任务的作战状态 ────────────────────────────────────────────────────────────
// 演示里只有「Acme 官网」那个任务绑了 SRC 作战模式。进度是摆好的：第一阶段走完、第二阶段过了一半，
// 其余没开始；人工确认与采纳演进叠在这份底稿上，叠法照后端 Derive（人工记录优先，审批不阻塞）。

const MOCK_ENGAGED_TASK = "t-acme-web";
const MOCK_ENGAGED_MODE = "src";

const MOCK_SIGNALS: EngagementProgress["signals"] = {
  assets: 23,
  facts: 61,
  src_triage_done: true,
  findings: 9,
  confirmed: 4,
  evidenced: 6,
  reported: 7,
  intents: 14,
  intent_done: 11,
  goals_met: 1,
  goals_total: 3,
  task_terminal: false,
};

interface MockEngagementState {
  seed: EngagementProgress;
  manualGates: Record<string, boolean>;
  adopted: Record<string, string>;
  stageOverride?: string;
}

let engagementState: MockEngagementState | null = null;

function seedProgress(mode: EngagementMode): EngagementProgress {
  const stages = mode.stages.map((stage, stageIndex) => {
    const gates = stage.gates.map((gate, gateIndex): EngagementGateState => {
      // 第一阶段的闸门全过；第二阶段隔一个过一个；审批类只能人工，底稿里一律没过。
      const bySignal = gate.kind !== "approval" && (stageIndex === 0 || (stageIndex === 1 && gateIndex % 2 === 0));
      return { ...gate, passed: bySignal, by: bySignal ? "signal" : "" };
    });
    const blocking = gates.filter((gate) => gate.kind !== "approval");
    const passed = blocking.filter((gate) => gate.passed).length;
    return {
      id: stage.id,
      name: stage.name,
      short: stage.short,
      intent: stage.intent,
      box: stage.box,
      budget: stage.budget,
      gates,
      passed,
      blocking: blocking.length,
      done: passed === blocking.length,
    } satisfies EngagementStageState;
  });
  return {
    mode: mode.key,
    mode_name: mode.name,
    stages,
    current_index: 0,
    current_stage: stages[0]?.id ?? "",
    all_done: false,
    signals: { ...MOCK_SIGNALS },
  };
}

function engagedState(taskId: string): MockEngagementState {
  if (taskId !== MOCK_ENGAGED_TASK) throw new MockHttpError(404, "任务没有绑定作战模式");
  if (!engagementState)
    engagementState = { seed: seedProgress(mockEngagementMode(MOCK_ENGAGED_MODE)), manualGates: {}, adopted: {} };
  return engagementState;
}

function deriveProgress(state: MockEngagementState): EngagementProgress {
  const mode = mockEngagementMode(MOCK_ENGAGED_MODE);
  const stages = state.seed.stages.map((stage) => {
    const gates = stage.gates.map((gate): EngagementGateState => {
      const decided = state.manualGates[gate.id];
      return decided === undefined ? { ...gate } : { ...gate, passed: decided, by: "manual" };
    });
    const blocking = gates.filter((gate) => gate.kind !== "approval");
    const passed = blocking.filter((gate) => gate.passed).length;
    return { ...stage, gates, passed, blocking: blocking.length, done: passed === blocking.length };
  });
  let currentIndex = stages.findIndex((stage) => !stage.done);
  const allDone = currentIndex === -1;
  if (allDone) currentIndex = stages.length - 1;
  if (state.stageOverride) {
    const override = stages.findIndex((stage) => stage.id === state.stageOverride);
    if (override >= 0) currentIndex = override;
  }
  return {
    mode: mode.key,
    mode_name: mode.name,
    stages,
    current_index: currentIndex,
    current_stage: stages[currentIndex]?.id ?? "",
    all_done: allDone,
    signals: { ...MOCK_SIGNALS },
  };
}

function mockTaskEngagementOf(state: MockEngagementState, taskId: string): TaskEngagement {
  const mode = mockEngagementMode(MOCK_ENGAGED_MODE);
  return clone({
    task_id: taskId,
    mode: mode.key,
    mode_name: mode.name,
    stage_override: state.stageOverride,
    progress: deriveProgress(state),
    manual_gates: state.manualGates,
    evolutions: mode.evolutions.map((rule: EngagementEvolution) => ({ ...rule, adopted_at: state.adopted[rule.id] })),
  });
}

export function mockTaskEngagement(taskId: string): TaskEngagement {
  return mockTaskEngagementOf(engagedState(taskId), taskId);
}

/** 任务列表 / 详情里的两个展示字段：绑了模式的演示任务带上，其余任务不动。 */
export function withMockEngagement(task: Task): Task {
  if (task.id !== MOCK_ENGAGED_TASK) return task;
  return {
    ...task,
    engagement_mode: MOCK_ENGAGED_MODE,
    engagement_stage: deriveProgress(engagedState(task.id)).current_stage,
  };
}

export function mockSetEngagementGate(taskId: string, body: Record<string, unknown>): TaskEngagement {
  const state = engagedState(taskId);
  const gateId = String(body.gate_id ?? "");
  const mode = mockEngagementMode(MOCK_ENGAGED_MODE);
  const gate = mode.stages.flatMap((stage) => stage.gates).find((item) => item.id === gateId);
  if (!gate) throw new MockHttpError(400, "闸门不存在");
  if (!gate.manual) throw new MockHttpError(400, "这个闸门按数据判定，不能人工确认");
  if (typeof body.passed === "boolean") state.manualGates[gateId] = body.passed;
  else delete state.manualGates[gateId];
  return mockTaskEngagementOf(state, taskId);
}

export function mockAdoptEvolution(taskId: string, body: Record<string, unknown>): TaskEngagement {
  const state = engagedState(taskId);
  const mode = mockEngagementMode(MOCK_ENGAGED_MODE);
  const rule = mode.evolutions.find((item) => item.id === String(body.evolution_id ?? ""));
  if (!rule) throw new MockHttpError(400, "演进规则不存在");
  state.adopted[rule.id] = new Date().toISOString();
  if (rule.to_stage) state.stageOverride = rule.to_stage;
  return mockTaskEngagementOf(state, taskId);
}

// ── 交付内容（五段 + 就绪度）与结构化复现 ─────────────────────────────────────

const SEVERITY_LABEL: Record<string, string> = { critical: "严重", high: "高危", medium: "中危", low: "低危" };
const SEVERITY_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 };
const INELIGIBLE: Record<string, string> = { false_positive: "已标记为误报", ignored: "已忽略", duplicate: "重复漏洞" };

type Sections = Partial<Record<"overview" | "impact" | "scope" | "repro" | "remediation", string>>;

// 演示报告的二级标题 → 交付五段。后端有一张更全的别名表（report/markdown.go），这里够用就行。
function sectionKey(title: string): keyof Sections | null {
  if (/范围/.test(title)) return "scope";
  if (/影响|危害/.test(title)) return "impact";
  if (/复现|测试过程/.test(title)) return "repro";
  if (/修复|建议/.test(title)) return "remediation";
  if (/概述|描述/.test(title)) return "overview";
  return null;
}

/** 按二级标题切章节；三级标题留在所在章节里。 */
export function splitSections(markdown: string): Sections {
  const out: Sections = {};
  let current: keyof Sections | null = null;
  let buffer: string[] = [];
  const flush = () => {
    if (!current) return;
    const text = buffer.join("\n").trim();
    if (text) out[current] = out[current] ? `${out[current]}\n\n${text}` : text;
  };
  for (const line of markdown.split("\n")) {
    const heading = /^##\s+(.+?)\s*$/.exec(line);
    if (heading) {
      flush();
      buffer = [];
      current = sectionKey(heading[1] ?? "");
      continue;
    }
    if (current) buffer.push(line);
  }
  flush();
  return out;
}

const overrides = new Map<string, DeliveryOverride>();
// 运行期的结构化复现：有键即人工动过；值为 null 表示人工删掉了，不再拿种子顶上。
const reproductions = new Map<string, FindingReproduction | null>();

// 给几条演示漏洞配结构化复现：每步挂回它在「关联流量」里绑定的那个抓包。
const REPRODUCTION_SEEDS: Record<string, Array<{ traffic_id: string; expected: string; proves: string }>> = {
  "f-1": [
    { traffic_id: "x-2", expected: "在搜索接口提交带报错注入的 q 参数", proves: "响应回显 MSSQL 版本，确认可注入" },
  ],
  "f-2": [
    { traffic_id: "x-8", expected: "登录后请求自己的订单 id=1001", proves: "正常返回本人订单，作为对照" },
    { traffic_id: "x-9", expected: "把 id 改成 1002 重放", proves: "返回他人订单（含收货地址），越权成立" },
  ],
};

type BindingLookup = (findingId: string, trafficId: string) => ReproductionTrafficRef | undefined;

function seedReproduction(finding: DemoFinding, bindingOf: BindingLookup): FindingReproduction | null {
  const seeds = REPRODUCTION_SEEDS[finding.id];
  if (!seeds) return null;
  const host = finding.assets?.[0]?.label;
  return {
    finding_id: finding.finding_id ?? finding.id,
    entry_point: host ? `https://${host}` : "",
    prerequisites: ["一个可登录的低权限账号"],
    steps: seeds.map((seed) => ({
      traffic_id: seed.traffic_id,
      expected: seed.expected,
      proves: seed.proves,
      traffic: bindingOf(finding.id, seed.traffic_id),
    })),
    source: "agent",
  };
}

export function mockFindingReproduction(finding: DemoFinding, bindingOf: BindingLookup): FindingReproduction | null {
  if (reproductions.has(finding.id)) return clone(reproductions.get(finding.id)) ?? null;
  const seeded = seedReproduction(finding, bindingOf);
  return seeded ? clone(seeded) : null;
}

const isString = (value: unknown): value is string => typeof value === "string";

/** 编号里的数字（"f-12" → 12）：只用于排序；比对一律用字符串。 */
function idNumber(value: number | string): number {
  return Number(String(value).replace(/\D/g, "")) || 0;
}

/** 演示漏洞的编号是 "f-12" 这样的字符串；补写状态这类接口的 finding_id 按后端的形状是整数，取其中的数字。
 *  交付内容与报告里的 finding_id 不走这里——沿用列表里的编号，报告向导拿它来对（见 mockDeliveryFinding）。 */
function numericFindingId(finding: Pick<Finding, "id" | "finding_id">): number {
  return idNumber(finding.finding_id ?? finding.id);
}

export function mockSetFindingReproduction(
  finding: DemoFinding,
  body: Record<string, unknown>,
  bindingOf: BindingLookup,
): FindingReproduction {
  const steps: ReproductionStep[] = (Array.isArray(body.steps) ? body.steps : [])
    .filter((step): step is Record<string, unknown> => typeof step === "object" && step !== null)
    .filter((step) => isString(step.proves) && step.proves.trim() !== "")
    .map((step) => ({
      traffic_id: isString(step.traffic_id) ? step.traffic_id : undefined,
      request: isString(step.request) ? step.request : undefined,
      response: isString(step.response) ? step.response : undefined,
      expected: isString(step.expected) ? step.expected : undefined,
      proves: String(step.proves),
      traffic: isString(step.traffic_id) ? bindingOf(finding.id, step.traffic_id) : undefined,
    }));
  const reproduction: FindingReproduction = {
    finding_id: finding.finding_id ?? finding.id,
    entry_point: isString(body.entry_point) ? body.entry_point.trim() : "",
    prerequisites: Array.isArray(body.prerequisites) ? body.prerequisites.filter(isString) : [],
    steps,
    source: "manual",
    updated_at: new Date().toISOString(),
  };
  reproductions.set(finding.id, reproduction);
  return clone(reproduction);
}

export function mockClearFindingReproduction(findingId: string): void {
  reproductions.set(findingId, null);
}

// 一段内容有没有：没有来源就是缺。
function sectionMissing(section: DeliverySection): boolean {
  return section.source === undefined;
}

function pickSection(overrideText: string | undefined, reportText: string | undefined): DeliverySection {
  if (overrideText?.trim()) return { text: overrideText.trim(), source: "override" };
  if (reportText?.trim()) return { text: reportText.trim(), source: "report" };
  return {};
}

/** 把一条演示漏洞整理成交付五段并判定就绪度；口径照后端 DeriveDeliveryFinding（人工覆盖 > 结构化复现 > 报告章节 > 证据）。 */
export function mockDeliveryFinding(finding: DemoFinding, number = 0): DeliveryFinding {
  const override = overrides.get(finding.id);
  const sections = splitSections(finding.report ?? "");
  // 人工删掉过（值为 null）就不再拿种子顶上。
  const stored = reproductions.get(finding.id);
  const reproduction = stored ?? seedReproduction(finding, () => undefined);
  const hazard = pickSection(override?.hazard, sections.impact);
  const description = pickSection(override?.description, sections.overview);
  const remediation = pickSection(override?.remediation, sections.remediation);
  let reproductionSection: DeliverySection = pickSection(override?.reproduction, sections.repro);
  if (!override?.reproduction?.trim() && reproduction && reproduction.steps.length > 0) {
    reproductionSection = { source: "reproduction", steps: clone(reproduction) };
  } else if (!override?.reproduction?.trim() && !sections.repro?.trim() && finding.evidence?.trim()) {
    reproductionSection = { text: finding.evidence.trim(), source: "evidence" };
  }

  const ineligibleReason =
    INELIGIBLE[finding.status ?? ""] ?? (finding.intake_status === "rejected" ? "SRC 收录裁决为拒收" : undefined);
  const missing: string[] = [];
  if (!hazard.text) missing.push("漏洞危害");
  if (!description.text) missing.push("漏洞描述");
  if (sectionMissing(reproductionSection)) missing.push("漏洞复现");
  if (!remediation.text) missing.push("修复建议");
  const title = override?.title?.trim() || finding.name?.trim() || finding.vulnclass?.trim() || "未命名漏洞";
  return {
    // 沿用任务漏洞列表里的编号（演示里是 "f-1" 这样的字符串）：报告向导拿列表的编号来对就绪度。
    finding_id: finding.finding_id ?? finding.id,
    number,
    title,
    name: finding.name ?? "",
    vulnclass: finding.vulnclass,
    severity: finding.severity as Severity,
    severity_label: SEVERITY_LABEL[finding.severity ?? ""] ?? "未定级",
    status: finding.status ?? "pending",
    hazard,
    description,
    reproduction: reproductionSection,
    remediation,
    evidence_version: 1,
    report_evidence_version: 1,
    eligible: !ineligibleReason,
    ineligible_reason: ineligibleReason,
    ready: missing.length === 0,
    missing,
    incomplete: missing.length > 0,
    detailed: (finding.report ?? "").trim(),
  };
}

export function mockFindingDelivery(finding: DemoFinding): FindingDeliveryResponse {
  return { delivery: mockDeliveryFinding(finding), override: overrides.get(finding.id) ?? null };
}

const textOf = (value: unknown): string => (isString(value) ? value : "");

export function mockSetFindingDelivery(finding: DemoFinding, body: Record<string, unknown>): FindingDeliveryResponse {
  overrides.set(finding.id, {
    finding_id: numericFindingId(finding),
    title: textOf(body.title),
    hazard: textOf(body.hazard),
    description: textOf(body.description),
    reproduction: textOf(body.reproduction),
    remediation: textOf(body.remediation),
    updated_at: new Date().toISOString(),
  });
  return mockFindingDelivery(finding);
}

export function mockClearFindingDelivery(finding: DemoFinding): FindingDeliveryResponse {
  overrides.delete(finding.id);
  return mockFindingDelivery(finding);
}

export function mockDeliveryCheck(findings: DemoFinding[], ids: unknown): Array<DeliveryFinding> {
  const wanted = new Set((Array.isArray(ids) ? ids : []).map(String));
  return findings
    .filter((finding) => wanted.has(String(finding.finding_id ?? finding.id)))
    .map((finding) => mockDeliveryFinding(finding));
}

// ── 交付报告记录 ──────────────────────────────────────────────────────────────

interface MockReport {
  record: ReportRecord;
  doc: DeliveryDoc;
}

const reports: MockReport[] = [];
let reportSeq = 0;

export function mockListReports(): ReportListResponse {
  return { reports: reports.map((report) => ({ ...report.record })), total: reports.length };
}

export function mockGetReport(id: string): ReportDetail {
  const report = reports.find((item) => item.record.id === id);
  if (!report) throw new MockHttpError(404, "报告不存在或已删除");
  return { record: { ...report.record }, doc: clone(report.doc) };
}

export function mockDeleteReport(id: string): void {
  const index = reports.findIndex((item) => item.record.id === id);
  if (index < 0) throw new MockHttpError(404, "报告不存在或已删除");
  reports.splice(index, 1);
}

/** 生成一份报告快照并存成记录。请求体按原样的 JSON 对象读；有漏洞进不了报告时照后端的口径抛 422，逐条带原因。 */
export function mockCreateReport(body: Record<string, unknown>, findings: DemoFinding[]): ReportDetail {
  const picked = mockDeliveryCheck(findings, body.finding_ids);
  const allowIncomplete = body.allow_incomplete === true;
  const problems: DeliveryProblem[] = [];
  for (const delivery of picked) {
    if (!delivery.eligible) {
      problems.push({
        finding_id: delivery.finding_id,
        title: delivery.title,
        reason: `不可交付：${delivery.ineligible_reason ?? ""}`,
        missing: delivery.missing,
        eligible: false,
        ready: delivery.ready,
      });
    } else if (!delivery.ready && !allowIncomplete) {
      problems.push({
        finding_id: delivery.finding_id,
        title: delivery.title,
        reason: `还缺：${delivery.missing.join("、")}`,
        missing: delivery.missing,
        eligible: true,
        ready: false,
      });
    }
  }
  if (problems.length > 0) {
    throw new MockHttpError(422, "有漏洞还不能进交付报告", { error: "有漏洞还不能进交付报告", problems });
  }
  picked.sort(
    (left, right) =>
      (SEVERITY_RANK[left.severity] ?? 9) - (SEVERITY_RANK[right.severity] ?? 9) ||
      idNumber(left.finding_id) - idNumber(right.finding_id),
  );
  const includeDetailed = body.include_detailed === true;
  const includeOverview = body.include_overview === true;
  const stats: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  let incomplete = 0;
  const items = picked.map((delivery, index) => {
    const item = { ...delivery, number: index + 1, incomplete: !delivery.ready };
    if (!item.ready) incomplete++;
    if (!includeDetailed) item.detailed = undefined;
    stats[item.severity as Severity] = (stats[item.severity as Severity] ?? 0) + 1;
    return item;
  });
  const now = new Date().toISOString();
  const title = textOf(body.title).trim() || "演示任务 漏洞报告";
  const client = textOf(body.client).trim();
  const taskId =
    typeof body.task_id === "number" || typeof body.task_id === "string" ? String(body.task_id) : undefined;
  const doc: DeliveryDoc = {
    title,
    client: client || undefined,
    generated_at: now,
    include_detailed: includeDetailed,
    include_overview: includeOverview,
    findings: items,
    stats,
    incomplete,
  };
  reportSeq++;
  const record: ReportRecord = {
    id: String(reportSeq),
    task_id: taskId,
    title,
    client,
    created_by: "demo",
    finding_ids: items.map((item) => String(item.finding_id)),
    finding_count: items.length,
    include_detailed: includeDetailed,
    include_overview: includeOverview,
    incomplete,
    stats,
    created_at: now,
  };
  reports.unshift({ record, doc });
  return { record: { ...record }, doc: clone(doc) };
}

/** 报告的 Markdown 形态，章节顺序同后端 DeliveryMarkdown；演示模式用它顶替下载。 */
export function mockReportMarkdown(id: string): string {
  const { doc } = mockGetReport(id);
  const lines = [`# ${doc.title}`, ""];
  if (doc.client) lines.push(`**委托方**：${doc.client}`, "");
  lines.push(`**生成时间**：${doc.generated_at.slice(0, 16).replace("T", " ")}`, "");
  if (doc.findings.length > 0) {
    let statLine = `**漏洞统计**：共 ${doc.findings.length} 个，严重 ${doc.stats.critical || 0}、高危 ${doc.stats.high || 0}、中危 ${doc.stats.medium || 0}、低危 ${doc.stats.low || 0}`;
    if (doc.incomplete > 0) statLine += `；其中 ${doc.incomplete} 个内容不全，已标「待补录」`;
    lines.push(statLine, "");
  }
  for (const finding of doc.findings) {
    lines.push(`## ${finding.number}. ${finding.title}`, "");
    if (finding.incomplete) lines.push(`> 内容不全，待补录：${finding.missing.join("、")}`, "");
    lines.push(`**漏洞标题：** ${finding.title}`, "");
    lines.push(`**漏洞危害：** ${finding.severity_label}`, "");
    const sectionText = (section: DeliverySection, label: string) => {
      if (section.steps) {
        const out: string[] = [];
        if (section.steps.entry_point) out.push(`入口点：${section.steps.entry_point}`, "");
        if (section.steps.prerequisites.length > 0) out.push(`前置条件：${section.steps.prerequisites.join("；")}`, "");
        section.steps.steps.forEach((step, index) => {
          out.push(`**步骤 ${index + 1}：${step.proves}**`, "");
          if (step.request?.trim()) out.push("请求：", "", "```http", step.request.trim(), "```", "");
          if (step.response?.trim()) out.push("响应：", "", "```http", step.response.trim(), "```", "");
        });
        return out;
      }
      return [`${label}`, "", section.text?.trim() || "（待补录）", ""];
    };
    lines.push(...sectionText(finding.description, "**漏洞描述：**"));
    lines.push("**漏洞复现：**", "");
    lines.push(...sectionText(finding.reproduction, ""));
    lines.push(...sectionText(finding.remediation, "**修复建议：**"));
  }
  return `${lines.join("\n").trimEnd()}\n`;
}

// ── 报告补写状态 ──────────────────────────────────────────────────────────────

export function mockFindingReportStatus(finding: DemoFinding): FindingReportStatus {
  return {
    finding_id: numericFindingId(finding),
    has_report: Boolean(finding.report?.trim()),
    report_chars: (finding.report ?? "").length,
    evidence_version: 1,
    report_evidence_version: 1,
    stale: false,
    regenerating: false,
  };
}

export function mockGenerateFindingReport(finding: DemoFinding): GenerateReportResponse {
  return {
    queued: true,
    status: "started",
    agent_key: "reporter",
    finding_id: numericFindingId(finding),
    finding_node_id: 0,
  };
}

// 批量补写报告：按档位从演示漏洞里挑几条，返回后端的聚合计数形状
// （server/finding_report_jobs.go 的 reportBacklogResult）。演示模式不真跑 Agent，
// 这里只保证界面拿到的字段齐全、不会把 undefined 显示给人。
export function mockReportBackfill(
  body: Record<string, unknown> | null | undefined,
  findings: readonly DemoFinding[],
): ReportBackfillResult {
  const rawMode = body?.mode;
  const mode: ReportBackfillMode = rawMode === "stale" || rawMode === "all" ? rawMode : "missing";
  const rawLimit = body?.limit;
  const limit = typeof rawLimit === "number" && rawLimit > 0 ? Math.min(rawLimit, 100) : 20;
  const rawTask = body?.task_id;
  const taskKey = rawTask != null && rawTask !== "" ? String(rawTask) : undefined;
  // 演示数据的 task_id 是 "t-acme-web" 这类字符串，请求里可能是数字；两边都转字符串比，
  // 只要有一边对得上就算命中。
  const scoped = findings.filter(
    (f) => taskKey === undefined || String(f.task_id) === taskKey || String(Number(taskKey)) === String(f.task_id),
  );
  const eligible = scoped.filter((f) => {
    const hasReport = Boolean(f.report?.trim());
    // 演示数据里没有 evidence_version，stale 视作「有报告即过期」。
    // 与后端 db/finding_reports.go 对齐：missing = 没报告；stale = 有报告但过期；
    // all = 两者都要（missing ∪ stale），不是只挑有报告的。
    if (mode === "missing") return !hasReport;
    if (mode === "stale") return hasReport;
    return true; // all
  });
  const picked = eligible.slice(0, limit).map((f) => numericFindingId(f));
  const numericTask =
    taskKey !== undefined && Number.isInteger(Number(taskKey)) && Number(taskKey) > 0 ? Number(taskKey) : undefined;
  return {
    mode,
    ...(numericTask !== undefined ? { task_id: numericTask } : {}),
    started: picked.length,
    finding_ids: picked,
    already_running: 0,
    skipped_low_src: 0,
    skipped_no_node: 0,
    rejected: 0,
  };
}
