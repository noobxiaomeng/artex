import {
  buildReportBackfillRequest,
  planReportBackfillClick,
  REPORT_BACKFILL_LIMIT,
  REPORT_BACKFILL_MODES,
  REPORT_BACKFILL_UNASSIGNED,
  reportBackfillNeedsConfirm,
  summarizeReportBackfill,
} from "./report-backfill.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 后端 report-backfill 只返回聚合计数（见 server/finding_report_jobs.go 的 reportBacklogResult）：
// started / already_running / skipped_low_src / skipped_no_node / rejected，没有逐条原因。
// 后端默认 limit 是 20（finding_report_jobs.go:31 reportBackfillDefault），上限 100（:32）。
const result = (over = {}) => ({
  mode: "missing",
  started: 0,
  finding_ids: [],
  already_running: 0,
  skipped_low_src: 0,
  skipped_no_node: 0,
  rejected: 0,
  ...over,
});

test("三档顺序固定为 missing / stale / all，且只有全部重写需要二次确认", () => {
  assert.deepEqual(
    REPORT_BACKFILL_MODES.map((m) => m.value),
    ["missing", "stale", "all"],
  );
  assert.equal(reportBackfillNeedsConfirm("missing"), false);
  assert.equal(reportBackfillNeedsConfirm("stale"), false);
  assert.equal(reportBackfillNeedsConfirm("all"), true);
});

test("limit 显式取后端上限 100，不依赖默认的 20", () => {
  assert.equal(REPORT_BACKFILL_LIMIT, 100);
});

test("成功提示说「已入队」而不是「成功」，并指向详情看进度", () => {
  const out = summarizeReportBackfill(result({ started: 5, finding_ids: [1, 2, 3, 4, 5] }));
  assert.equal(out.success, 5);
  assert.equal(out.failed, 0);
  assert.equal(out.skipped, 0);
  assert.equal(out.level, "success");
  assert.match(out.summary, /已入队.*5/);
  assert.match(out.summary, /失败.*0/);
  assert.match(out.summary, /详情/);
  assert.equal(out.reasons, null);
});

test("rejected 计入失败，原因覆盖服务停止 / 任务未配 LLM / 漏洞刚被删", () => {
  const out = summarizeReportBackfill(result({ started: 2, rejected: 3 }));
  assert.equal(out.success, 2);
  assert.equal(out.failed, 3);
  assert.equal(out.level, "warning");
  assert.match(out.reasons, /3 条.*未能入队/);
  assert.match(out.reasons, /漏洞刚被删/);
});

test("已在补写 / SRC 低危 / 无节点都算跳过，逐项列原因，均为 info 级", () => {
  const out = summarizeReportBackfill(
    result({ mode: "stale", already_running: 1, skipped_low_src: 2, skipped_no_node: 4 }),
  );
  assert.equal(out.success, 0);
  assert.equal(out.failed, 0);
  assert.equal(out.skipped, 7);
  assert.equal(out.level, "info");
  assert.match(out.reasons, /1 条.*已在补写/);
  assert.match(out.reasons, /2 条.*SRC/);
  assert.match(out.reasons, /4 条.*探索节点/);
});

test("只有跳过、无成功无失败时不能说「没有需要补写的漏洞」（会与原因自相矛盾）", () => {
  const out = summarizeReportBackfill(result({ already_running: 7 }));
  assert.equal(out.skipped, 7);
  assert.doesNotMatch(out.summary, /没有需要补写的漏洞/);
  assert.match(out.summary, /没有新入队/);
  assert.match(out.summary, /7 条已跳过/);
  assert.match(out.reasons, /7 条.*已在补写/);
});

test("范围标签进提示：stale 不弹确认框，只有提示能说明改了哪个范围", () => {
  const out = summarizeReportBackfill(result({ mode: "stale", started: 3 }), "全部任务");
  assert.match(out.summary, /全部任务/);
  assert.match(out.summary, /已入队 3 条/);
  const scoped = summarizeReportBackfill(result({ mode: "stale", started: 1 }), "任务 #12");
  assert.match(scoped.summary, /任务 #12/);
});

test("全零返回时说明没有需要补写的漏洞，而不是「成功 0 条，失败 0 条」", () => {
  const out = summarizeReportBackfill(result());
  assert.equal(out.level, "info");
  assert.equal(out.reasons, null);
  assert.match(out.summary, /没有需要补写的漏洞/);
  assert.deepEqual([out.success, out.failed, out.skipped], [0, 0, 0]);
});

test("字段缺失（演示模式的空对象）按 0 兜底，绝不显示 undefined", () => {
  const out = summarizeReportBackfill({});
  assert.deepEqual([out.success, out.failed, out.skipped], [0, 0, 0]);
  assert.doesNotMatch(out.summary, /undefined/);
  assert.equal(out.reasons, null);
});

test("请求体：全部任务不带 task_id，但显式带上 limit", () => {
  const req = buildReportBackfillRequest("all", "all");
  assert.equal(req.body.mode, "all");
  assert.equal(req.body.limit, REPORT_BACKFILL_LIMIT);
  assert.equal("task_id" in req.body, false);
  assert.match(req.scopeLabel, /全部任务/);
});

test("请求体：筛到具体任务时按 task_id 收窄范围", () => {
  const req = buildReportBackfillRequest("stale", "12");
  assert.equal(req.body.task_id, 12);
  assert.equal(req.body.limit, REPORT_BACKFILL_LIMIT);
  assert.match(req.scopeLabel, /12/);
});

test("请求体：「未关联」筛选项后端表达不了，退回全部任务并标记 widened", () => {
  const req = buildReportBackfillRequest("missing", "__unassigned__");
  assert.equal("task_id" in req.body, false);
  assert.match(req.scopeLabel, /全部任务/);
  assert.match(req.scopeLabel, /未关联/);
  assert.equal(req.widened, true);
  // 显式选「全部任务」不是放大，不该误标。
  assert.equal(buildReportBackfillRequest("missing", "all").widened, false);
  assert.equal(buildReportBackfillRequest("missing", "12").widened, false);
});

test("旧版存下来的异常任务筛选值会退回全部任务，必须标记 widened 并二次确认", () => {
  // 取值只可能来自 localStorage 里的旧值（页面 :268 只校验是字符串），
  // 这些值既不是 all、不是哨兵、也不是正整数，请求实际会落到全部任务。
  for (const bad of ["abc", "0", "-3", "1.5", ""]) {
    const req = buildReportBackfillRequest("missing", bad);
    assert.equal("task_id" in req.body, false, `异常值 ${JSON.stringify(bad)} 不该带 task_id`);
    assert.match(req.scopeLabel, /全部任务/);
    assert.equal(req.widened, true, `异常值 ${JSON.stringify(bad)} 退回全部任务必须标 widened`);
    assert.equal(planReportBackfillClick("missing", bad).kind, "confirm", `异常值 ${JSON.stringify(bad)} 必须先确认`);
  }
  // 显式「全部任务」与具体任务不受影响。
  assert.equal(buildReportBackfillRequest("missing", "all").widened, false);
  assert.equal(buildReportBackfillRequest("missing", "7").widened, false);
});

test("planReportBackfillClick：all 必确认；「未关联」下 missing/stale 范围被放大也要确认", () => {
  assert.deepEqual(planReportBackfillClick("missing", "all"), { kind: "run", scopeLabel: "全部任务" });
  assert.deepEqual(planReportBackfillClick("stale", "all"), { kind: "run", scopeLabel: "全部任务" });
  assert.equal(planReportBackfillClick("all", "all").kind, "confirm");
  assert.equal(planReportBackfillClick("missing", "12").kind, "run");
  // 静默放大：点「只补缺报告的」实际会改全库，必须先确认。
  assert.equal(planReportBackfillClick("missing", "__unassigned__").kind, "confirm");
  assert.equal(planReportBackfillClick("stale", "__unassigned__").kind, "confirm");
  assert.equal(planReportBackfillClick("all", "__unassigned__").kind, "confirm");
});

test("提示里范围只出现一次，不与外层括号嵌套", () => {
  const out = summarizeReportBackfill(
    result({ started: 3 }),
    buildReportBackfillRequest("missing", "__unassigned__").scopeLabel,
  );
  assert.match(out.summary, /范围：全部任务/);
  assert.doesNotMatch(out.summary, /（[^）]*（/);
});

// 源码钉子：档位必须真的驱动请求，确认必须真的走对话框——
// 这四处是「误操作重写报告」的最短路径，纯函数测试覆盖不到。
const page = readFileSync(new URL("../app/(main)/function/findings/page.tsx", import.meta.url), "utf8");

test("页面用 buildReportBackfillRequest 组请求（档位与任务筛选都进请求体），不写死 mode", () => {
  const call = page.indexOf("api.reportBackfill(");
  assert.ok(call > 0, "页面没有调用 api.reportBackfill");
  const start = page.lastIndexOf("const runBackfill", call);
  assert.ok(start > 0 && start < call, "找不到 runBackfill");
  const end = page.indexOf("[task],", call);
  assert.ok(end > call, "找不到 runBackfill 结尾");
  const body = page.slice(start, end);
  // 请求实参必须原样来自 buildReportBackfillRequest(mode, task)，不能另组一份丢掉 task_id。
  assert.match(body, /const\s*\{\s*body,\s*scopeLabel\s*\}\s*=\s*buildReportBackfillRequest\(mode,\s*task\)/);
  assert.match(body, /api\.reportBackfill\(body\)/, "必须直接把构造好的 body 发出去");
  assert.doesNotMatch(body, /api\.reportBackfill\(\{/, "不能在调用处另组请求体（会丢掉 task_id）");
  assert.doesNotMatch(body, /mode:\s*"all"/, "不能写死 mode");
  assert.match(body, /summarizeReportBackfill\(result,\s*scopeLabel\)/);
});

test("菜单项 onClick 必须经 chooseBackfillMode(mode.value)，不能直调 runBackfill 或写死档位", () => {
  const items = page.indexOf("REPORT_BACKFILL_MODES.map");
  assert.ok(items > 0, "找不到档位菜单渲染");
  const onClick = page.indexOf("onClick=", items);
  assert.ok(onClick > items, "菜单项没有 onClick");
  // 取到该属性结束（DropdownMenuItem 的收尾 `>`），而不是箭头函数里的第一个 `>`。
  const end = page.indexOf("\n", page.indexOf("chooseBackfillMode", onClick));
  const handler = page.slice(onClick, end > 0 ? end : onClick + 120);
  assert.match(handler, /chooseBackfillMode\(mode\.value\)/, "菜单项必须调 chooseBackfillMode(mode.value)");
  assert.doesNotMatch(handler, /runBackfill\(/, "菜单项不能绕过 chooseBackfillMode 直调 runBackfill");
  assert.doesNotMatch(handler, /chooseBackfillMode\("(missing|stale|all)"\)/, "不能写死档位");
});

test("chooseBackfillMode 按 planReportBackfillClick(mode, task) 分支，确认分支只开对话框", () => {
  const start = page.indexOf("const chooseBackfillMode");
  assert.ok(start > 0, "找不到 chooseBackfillMode");
  const end = page.indexOf("[runBackfill, task]", start);
  assert.ok(end > start, "找不到 chooseBackfillMode 结尾");
  const fn = page.slice(start, end);
  // 必须把 task 一并传进 plan，否则「未关联」放大到全库时不确认。
  assert.match(fn, /planReportBackfillClick\(mode,\s*task\)/, "必须按 planReportBackfillClick(mode, task) 分支");
  const ifStart = fn.indexOf('plan.kind === "confirm"');
  assert.ok(ifStart > 0, "确认分支必须判 plan.kind");
  const ifStatement = fn.slice(ifStart, fn.indexOf("else", ifStart));
  assert.doesNotMatch(ifStatement, /runBackfill\(mode\)/, "确认分支里不能直调 runBackfill");
  assert.match(ifStatement, /setPendingBackfill\(/, "确认分支必须只开对话框");
});

test("二次确认对话框展示 pendingBackfill 的范围并接到 runBackfill（点确认才发请求）", () => {
  const dialog = page.indexOf("<AlertDialog");
  assert.ok(dialog > 0, "页面没有 AlertDialog");
  const description = page.indexOf("<AlertDialogDescription", dialog);
  assert.match(page.slice(description, page.indexOf("</AlertDialogDescription>", description)), /scopeLabel/);
  const action = page.indexOf("<AlertDialogAction", dialog);
  assert.ok(action > dialog, "AlertDialog 里没有 Action");
  const actionBody = page.slice(action, page.indexOf("</AlertDialogAction>", action));
  assert.match(actionBody, /runBackfill\(mode\)/, "确认按钮必须调用 runBackfill");
});

test("「未关联」哨兵值与列表页的 UNASSIGNED_TASK 保持一致（不各写一份）", () => {
  const table = readFileSync(
    new URL("../app/(main)/function/findings/_components/findings-table.tsx", import.meta.url),
    "utf8",
  );
  const match = table.match(/export const UNASSIGNED_TASK = "([^"]+)"/);
  assert.ok(match, "找不到 UNASSIGNED_TASK 定义");
  assert.equal(REPORT_BACKFILL_UNASSIGNED, match[1]);
});
