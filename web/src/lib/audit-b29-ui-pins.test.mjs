// 审计 B29 工作包的前端源码钉子（2026-12-06）。
//
// 这三处修复都落在 React 组件 / 页面里，node --test 起不了 .tsx（React 运行时 + 路径别名），
// 所以照 report-backfill.test.mjs / components-audit-fixes.test.mjs 的既有做法：读源码文本做断言。
// 每条用例都对应一处「撤掉修复就必然变红」的代码。
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (path) => readFileSync(new URL(path, import.meta.url), "utf8");

const tasksPage = read("../app/(main)/function/tasks/page.tsx");
const engagementTab = read("../app/(main)/function/tasks/detail/_tabs/engagement-tab.tsx");
const approvalRecords = read("../components/approval-records.tsx");
const explorationGraph = read("../components/exploration-graph.tsx");

// 把一段源码按起止标记截出来（起止标记各自必须出现且唯一）。
function slice(source, from, to, label) {
  const i = source.indexOf(from);
  assert.ok(i >= 0, `找不到 ${label} 的起点：${from}`);
  const j = source.indexOf(to, i);
  assert.ok(j > i, `找不到 ${label} 的终点：${to}`);
  return source.slice(i, j);
}

// ---- 1. tasks/page.tsx 的批量归档：100 上限 + 不吞异常 --------------------------
test("批量归档超过 100 个时前端先拦下，不把 400 丢给弹窗", () => {
  const body = slice(
    tasksPage,
    "const archiveSelectedTasks = React.useCallback(async () => {",
    "const controlSelectedTasks = React.useCallback(",
    "archiveSelectedTasks",
  );
  assert.match(
    body,
    /if \(archivableTaskIDs\.length > 100\) \{\s*toast\.error\(translate\("taskUI\.archiveBatchLimit"\)\);\s*return;\s*\}/,
    "缺少「超过 100 个先提示并返回」的前置判断（后端 server/task_archives.go 超了回 400）",
  );
});

test("批量归档的请求包了 try/catch，失败时给出提示而不是静默让弹窗挂着", () => {
  const body = slice(
    tasksPage,
    "const archiveSelectedTasks = React.useCallback(async () => {",
    "const controlSelectedTasks = React.useCallback(",
    "archiveSelectedTasks",
  );
  assert.match(
    body,
    /try \{\s*const result = await api\.archiveTasks\(archivableTaskIDs\);/,
    "archiveTasks 必须包在 try 里",
  );
  assert.match(
    body,
    /catch \(error\) \{\s*toast\.error\(liveT\("taskUI\.archiveRequestFailed", \{ message: \(error as Error\)\.message \}\)\);/,
    "catch 里必须提示失败原因",
  );
});

// ---- 2. engagement-tab.tsx 的「重新判定」：reloading 只归设置它的请求清 ----------
test("作战页签：非 quiet 请求回来时必须清掉 reloading，不被 quiet 轮询抢走的序号挡住", () => {
  const body = slice(engagementTab, "const load = React.useCallback(", "[taskId],", "load");
  const finallyBlock = body.slice(body.indexOf("} finally {"));
  assert.ok(finallyBlock.length > 0, "找不到 load 的 finally 块");
  // 修复后的形态：setLoaded 在 mine 判断里，setReloading(false) 在判断外、只按 quiet 决定。
  assert.match(finallyBlock, /if \(mine === loadSeq\.current\) setLoaded\(true\);/, "setLoaded 仍应按序号守卫");
  assert.match(
    finallyBlock,
    /if \(!quiet\) setReloading\(false\);/,
    "setReloading(false) 必须在 mine 判断之外，否则被轮询推高序号后按钮永久转圈",
  );
  assert.doesNotMatch(
    finallyBlock,
    /if \(mine === loadSeq\.current\) \{\s*setLoaded\(true\);\s*if \(!quiet\) setReloading\(false\);/,
    "setReloading(false) 不能塞进 mine 判断里（那正是永久卡住的写法）",
  );
});

// ---- 3. 复制走 copyText（非安全上下文下降级） ----------------------------------
test("审批详情的 CodeBlock 复制走 copyText，不再裸调 navigator.clipboard.writeText", () => {
  assert.match(
    approvalRecords,
    /import \{ cn, copyText \} from "@\/lib\/utils";/,
    "approval-records 应 import copyText",
  );
  const body = slice(approvalRecords, "async function copy() {", "return (", "CodeBlock 的 copy");
  assert.match(
    body,
    /if \(await copyText\(text\)\) toast\.success\((?:"已复制"|ui\("screen\.8f6f8d979c981c"\))\);/,
    "成功分支应来自 copyText 的返回值",
  );
  assert.match(
    body,
    /else toast\.error\((?:"复制失败，请手动选择内容复制"|ui\("screen\.3889e92517c51b"\))\);/,
    "失败分支要保留提示",
  );
  assert.doesNotMatch(
    body,
    /navigator\.clipboard\??\.writeText\(/,
    "不应再裸调 navigator.clipboard（IP + HTTP 下是 undefined）",
  );
});

test("图谱详情抽屉的复制走 copyText，失败时不假装已复制", () => {
  assert.match(
    explorationGraph,
    /import \{ cn, copyText \} from "@\/lib\/utils";/,
    "exploration-graph 应 import copyText",
  );
  const body = slice(explorationGraph, "const copy = async () => {", "return (", "NodeDetailSheet 的 copy");
  assert.match(body, /copyText\(raw\)/, "应调用 copyText(raw)");
  assert.match(
    body,
    /if \(!ok\) return;|if \(!\(await copyText\(raw\)\)\) return;/,
    "复制失败必须提前返回，不能置 copied",
  );
  assert.doesNotMatch(
    body,
    /navigator\.clipboard\??\.writeText\(/,
    "不应再用 navigator.clipboard 的可选链（会被整条短路）",
  );
});
