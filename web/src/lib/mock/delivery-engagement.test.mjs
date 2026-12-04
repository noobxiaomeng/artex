import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 演示模式的交付 / 作战 mock：纯函数部分单测。与重放器的测试同一种加载方式：Node 20 也能跑。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const {
  MockHttpError,
  mockAdoptEvolution,
  mockClearFindingDelivery,
  mockClearFindingReproduction,
  mockCreateReport,
  mockDeliveryCheck,
  mockDeliveryFinding,
  mockDeleteReport,
  mockEngagementMode,
  mockEngagementModes,
  mockFindingReproduction,
  mockGetReport,
  mockListReports,
  mockReportMarkdown,
  mockSetEngagementGate,
  mockSetFindingDelivery,
  mockSetFindingReproduction,
  mockTaskEngagement,
  splitSections,
  withMockEngagement,
} = require("./delivery-engagement.ts");
const { isEngagementMode, isTaskEngagement } = require("../engagement-meta.ts");

const REPORT =
  "## 漏洞概述\n\n概述正文\n\n### 细节\n\n三级标题留在概述里\n\n## 影响\n\n危害正文\n\n## 复现步骤\n\n1. 第一步\n\n## 修复建议\n\n修复正文\n";

// 演示漏洞的编号是 "f-12" 这样的字符串；交付内容里的 finding_id 沿用列表里的这个编号（向导靠它对上），只有补写状态那类
// 接口按整数给，取其中的数字。
function finding(id, over = {}) {
  return {
    id,
    name: `漏洞 ${id}`,
    vulnclass: "IDOR",
    severity: "high",
    status: "pending",
    summary: "摘要",
    evidence: "GET /orders?id=1002",
    report: REPORT,
    assets: [],
    ...over,
  };
}

// 调用抛出的错误的状态码；没抛就返回 undefined。
function statusOf(fn) {
  try {
    fn();
  } catch (error) {
    return error.status;
  }
  return undefined;
}

test("splitSections：按二级标题切章节，三级标题留在所在章节里", () => {
  const sections = splitSections(REPORT);
  assert.equal(sections.overview, "概述正文\n\n### 细节\n\n三级标题留在概述里");
  assert.equal(sections.impact, "危害正文");
  assert.equal(sections.repro, "1. 第一步");
  assert.equal(sections.remediation, "修复正文");
  assert.deepEqual(splitSections("没有二级标题的一段话"), {});
});

test("mockDeliveryFinding：五段来自报告章节，四段齐算就绪；误报 / SRC 拒收进不了报告", () => {
  const ready = mockDeliveryFinding(finding("f-901"));
  assert.equal(ready.ready, true);
  assert.equal(ready.eligible, true);
  assert.equal(ready.finding_id, "f-901");
  assert.deepEqual(ready.missing, []);
  assert.equal(ready.hazard.source, "report");
  assert.equal(ready.description.text, "概述正文\n\n### 细节\n\n三级标题留在概述里");
  // 没有报告时复现退到证据原文，其余三段缺。
  const bare = mockDeliveryFinding(finding("f-902", { report: undefined }));
  assert.equal(bare.reproduction.source, "evidence");
  assert.deepEqual(bare.missing, ["漏洞危害", "漏洞描述", "修复建议"]);
  const vetoed = mockDeliveryFinding(finding("f-903", { status: "false_positive" }));
  assert.equal(vetoed.eligible, false);
  assert.equal(vetoed.ineligible_reason, "已标记为误报");
  const rejected = mockDeliveryFinding(finding("f-904", { intake_status: "rejected" }));
  assert.equal(rejected.eligible, false);
  assert.equal(rejected.ineligible_reason, "SRC 收录裁决为拒收");
  // 批量核对只认要的那几条；编号沿用列表里的那个（演示里是 "f-906" 这样的字符串）。
  assert.deepEqual(
    mockDeliveryCheck([finding("f-905"), finding("f-906")], ["f-906"]).map((item) => item.finding_id),
    ["f-906"],
  );
});

test("批量就绪度与任务漏洞列表用同一个编号：报告向导拿列表里的编号来对（2026-11-30 实测演示模式时向导是空的）", () => {
  // 任务漏洞列表的形状：finding_id 就是它自己的 id。
  const listed = [finding("f-921"), finding("f-922"), { ...finding("f-923"), finding_id: 923 }].map((item) => ({
    ...item,
    finding_id: item.finding_id ?? item.id,
  }));
  const checked = mockDeliveryCheck(
    listed,
    listed.map((item) => item.finding_id),
  );
  // 向导（report-builder）就是这样对的：String(item.finding_id)。
  const byId = new Map(checked.map((item) => [String(item.finding_id), item]));
  assert.deepEqual(
    listed.map((item) => byId.has(String(item.finding_id ?? item.id))),
    [true, true, true],
  );
  // 被拦下时逐条原因里带的也是同一个编号。
  const bad = [{ ...finding("f-924", { status: "false_positive" }), finding_id: "f-924" }];
  let thrown;
  try {
    mockCreateReport({ finding_ids: ["f-924"] }, bad);
  } catch (error) {
    thrown = error;
  }
  assert.ok(thrown instanceof MockHttpError, "应当被拦下");
  assert.deepEqual(
    thrown.body.problems.map((problem) => problem.finding_id),
    ["f-924"],
  );
});

test("交付内容的人工覆盖：覆盖优先于报告章节，撤销后回到报告章节", () => {
  const item = finding("f-911");
  const saved = mockSetFindingDelivery(item, { title: "自定义标题", hazard: "人工写的危害", remediation: 42 });
  assert.equal(saved.delivery.title, "自定义标题");
  assert.equal(saved.delivery.hazard.source, "override");
  assert.equal(saved.delivery.hazard.text, "人工写的危害");
  // 不是字符串的字段当没覆盖：修复建议仍来自报告。
  assert.equal(saved.delivery.remediation.source, "report");
  assert.equal(saved.override.title, "自定义标题");
  const cleared = mockClearFindingDelivery(item);
  assert.equal(cleared.override, null);
  assert.equal(cleared.delivery.title, "漏洞 f-911");
  assert.equal(cleared.delivery.hazard.source, "report");
});

test("结构化复现：没有种子的漏洞默认没有；人工存过就有，人工删掉后不再拿种子顶上", () => {
  const item = finding("f-921");
  assert.equal(
    mockFindingReproduction(item, () => undefined),
    null,
  );
  const saved = mockSetFindingReproduction(
    item,
    {
      entry_point: " https://demo.test ",
      prerequisites: ["低权限账号", 7],
      steps: [{ proves: "第一步", traffic_id: "x-1", request: "GET /a" }, { expected: "没有 proves 的步骤被丢掉" }],
    },
    (findingId, trafficId) => ({
      binding_id: `b-${findingId}-${trafficId}`,
      role: "proof",
      method: "GET",
      url: "https://demo.test/a",
      status: 200,
    }),
  );
  assert.equal(saved.source, "manual");
  assert.equal(saved.entry_point, "https://demo.test");
  assert.deepEqual(saved.prerequisites, ["低权限账号"]);
  assert.equal(saved.steps.length, 1);
  assert.equal(saved.steps[0].traffic.binding_id, "b-f-921-x-1");
  mockClearFindingReproduction(item.id);
  assert.equal(
    mockFindingReproduction(item, () => undefined),
    null,
  );
  // 给 f-2 配的种子：两步，各自挂回关联流量。
  const seeded = mockFindingReproduction(finding("f-2"), (_findingId, trafficId) => ({ binding_id: `b-${trafficId}` }));
  assert.equal(seeded.steps.length, 2);
  assert.equal(seeded.steps[1].traffic.binding_id, "b-x-9");
});

test("mockCreateReport：进不了报告的抛 422 并逐条带原因；允许带不完整的才过，严重在前、编号从 1 起", () => {
  const findings = [
    finding("f-931", { severity: "low", report: REPORT }),
    finding("f-932", { severity: "critical", report: REPORT }),
    finding("f-933", { status: "false_positive", report: REPORT }),
    finding("f-934", { report: undefined }),
  ];
  const ids = findings.map((item) => item.id);
  // 误报的、四段不齐的都进不了。
  let thrown;
  try {
    mockCreateReport({ finding_ids: ids }, findings);
  } catch (error) {
    thrown = error;
  }
  assert.ok(thrown instanceof MockHttpError, "应当被拦下");
  assert.equal(thrown.status, 422);
  assert.deepEqual(thrown.body.problems.map((problem) => problem.finding_id).sort(), ["f-933", "f-934"]);
  assert.match(thrown.body.problems.find((problem) => problem.finding_id === "f-933").reason, /不可交付：已标记为误报/);
  assert.match(
    thrown.body.problems.find((problem) => problem.finding_id === "f-934").reason,
    /还缺：漏洞危害、漏洞描述、修复建议/,
  );

  // 丢掉误报、允许带不完整的：生成成功；严重的排前面，编号从 1 起，统计按等级数。
  const created = mockCreateReport(
    {
      task_id: "t-acme-web",
      finding_ids: ["f-931", "f-932", "f-934"],
      allow_incomplete: true,
      title: "季度报告",
      client: "演示公司",
      include_overview: true,
    },
    findings,
  );
  assert.match(created.record.id, /^\d+$/);
  assert.equal(created.record.task_id, "t-acme-web");
  assert.deepEqual(
    created.doc.findings.map((item) => item.finding_id),
    ["f-932", "f-934", "f-931"],
  );
  assert.deepEqual(
    created.doc.findings.map((item) => item.number),
    [1, 2, 3],
  );
  assert.equal(created.doc.incomplete, 1);
  assert.equal(created.doc.stats.critical, 1);
  assert.equal(created.doc.stats.high, 1);
  assert.equal(created.doc.stats.low, 1);
  assert.equal(created.doc.include_detailed, false);

  // 列表、单条、Markdown、删除。
  const id = created.record.id;
  assert.equal(mockListReports().total, 1);
  assert.equal(mockGetReport(id).doc.title, "季度报告");
  const markdown = mockReportMarkdown(id);
  assert.match(markdown, /# 季度报告/);
  assert.match(markdown, /\*\*委托方\*\*：演示公司/);
  assert.match(markdown, /## 1\. 漏洞 f-932/);
  assert.match(markdown, /\*\*漏洞统计\*\*：共 3 个，严重 1、高危 1、中危 0、低危 1；其中 1 个内容不全/);
  assert.match(markdown, /> 内容不全，待补录：漏洞危害、漏洞描述、修复建议/);
  mockDeleteReport(id);
  assert.equal(mockListReports().total, 0);
  assert.equal(
    statusOf(() => mockGetReport(id)),
    404,
  );
});

test("作战模式：列表 7 个都能过界面的校验、不带简报；详情带简报；未知 key 抛 404", () => {
  const { modes, meta } = mockEngagementModes();
  assert.equal(modes.length, 7);
  for (const mode of modes) {
    assert.ok(isEngagementMode(mode), `${mode.key} 没通过校验`);
    assert.equal(mode.brief, undefined);
  }
  assert.equal(meta.boxes.black, "纯黑盒");
  const src = mockEngagementMode("src");
  assert.match(src.brief, /【作战模式】SRC 漏洞挖掘/);
  assert.equal(
    statusOf(() => mockEngagementMode("nope")),
    404,
  );
});

test("任务的作战状态：只有演示任务绑了模式；人工记录优先于底稿；采纳带 to_stage 的演进改当前阶段", () => {
  assert.equal(
    statusOf(() => mockTaskEngagement("t-other")),
    404,
  );
  const state = mockTaskEngagement("t-acme-web");
  assert.ok(isTaskEngagement(state));
  assert.equal(state.mode, "src");
  assert.equal(state.progress.stages[0].done, true);
  assert.equal(state.progress.current_index, 1);
  assert.equal(state.progress.stages[1].done, false);
  assert.equal(state.progress.all_done, false);
  assert.ok(state.evolutions.every((rule) => rule.adopted_at === undefined));
  // 审批类只能人工：底稿里一律没过。
  const approval = state.progress.stages.flatMap((stage) => stage.gates).find((gate) => gate.kind === "approval");
  assert.equal(approval.passed, false);

  // 数据判定的闸门不能人工改；可人工确认的能确认、能撤回。
  const byData = state.progress.stages[0].gates[0];
  assert.equal(byData.manual, false);
  assert.equal(
    statusOf(() => mockSetEngagementGate("t-acme-web", { gate_id: byData.id, passed: false })),
    400,
  );
  assert.equal(
    statusOf(() => mockSetEngagementGate("t-acme-web", { gate_id: "nope", passed: true })),
    400,
  );
  const open = state.progress.stages[1].gates.find((gate) => gate.manual && !gate.passed);
  assert.ok(open, "第二阶段应当有一个可人工确认、还没过的闸门");
  const confirmed = mockSetEngagementGate("t-acme-web", { gate_id: open.id, passed: true });
  const confirmedGate = confirmed.progress.stages[1].gates.find((gate) => gate.id === open.id);
  assert.equal(confirmedGate.by, "manual");
  assert.equal(confirmedGate.passed, true);
  // 第二阶段两个闸门都过了 → 阶段走完，当前阶段后移。
  assert.equal(confirmed.progress.stages[1].done, true);
  assert.ok(confirmed.progress.current_index > 1);
  // 撤回：回到按数据判定（没过）。
  const withdrawn = mockSetEngagementGate("t-acme-web", { gate_id: open.id });
  assert.equal(withdrawn.progress.stages[1].gates.find((gate) => gate.id === open.id).passed, false);
  assert.equal(withdrawn.progress.current_index, 1);

  // 任务列表 / 详情用的两个展示字段：只有演示任务带。
  const shown = withMockEngagement({ id: "t-acme-web" });
  assert.equal(shown.engagement_mode, "src");
  assert.equal(shown.engagement_stage, state.progress.current_stage);
  assert.equal(withMockEngagement({ id: "t-other" }).engagement_mode, undefined);

  // 采纳带 to_stage 的演进：当前阶段改过去；采纳时间记上。
  const rule = mockEngagementMode("src").evolutions.find((item) => item.to_stage);
  assert.ok(rule, "SRC 模式应当有带 to_stage 的演进");
  const adopted = mockAdoptEvolution("t-acme-web", { evolution_id: rule.id });
  assert.equal(adopted.progress.current_stage, rule.to_stage);
  assert.equal(typeof adopted.evolutions.find((item) => item.id === rule.id).adopted_at, "string");
  assert.equal(adopted.stage_override, rule.to_stage);
  assert.equal(
    statusOf(() => mockAdoptEvolution("t-acme-web", { evolution_id: "nope" })),
    400,
  );
});
