import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 这些是「建任务」页面上的源码钉子：都是行为回归，没法脱离 React/DOM 直接跑，
// 只能对着真实源码校验关键写法还在（一旦被删/被改回，对应的用户可见 bug 就会回来）。
const tasksPage = () => readFileSync(new URL("../app/(main)/function/tasks/page.tsx", import.meta.url), "utf8");
const typesSrc = () => readFileSync(new URL("./types.ts", import.meta.url), "utf8");

// 2026-12-10（任务 #30 复盘 R9 / R10）：作战模式可以用 automation 段声明「不算资产覆盖度」「不自动派生
// 会话」（CTF 竞赛）。建任务请求里 coverage_enabled 总是显式带的，前端不按模式预填的话后端的默认值
// 永远用不上：CTF 任务照样算覆盖度、照样被覆盖提醒带着去补资产。
test("作战模式类型带 automation 段（coverage / auto_review 都可省略）", () => {
  assert.ok(
    has(typesSrc(), "automation?: { coverage?: boolean; auto_review?: boolean };"),
    "EngagementMode 应带 automation 段",
  );
});

test("选了作战模式后「资产覆盖度」复选框预填成模式的默认值", () => {
  const page = tasksPage();
  assert.ok(
    has(page, "setCoverageEnabled(selectedEngagementMode.automation?.coverage !== false);"),
    "模式预填的那段 effect 应带上覆盖度开关",
  );
  // 取消选模式时复选框要回到默认的开，不能停在上一个模式的默认值上（选过 CTF 再取消，覆盖度还是关的）。
  assert.ok(
    /if \(!selectedEngagementMode\) \{\s*(?:\/\/[^\n]*\n\s*)?setCoverageEnabled\(true\);\s*return;/.test(page),
    "取消选模式时覆盖度应回到默认的开",
  );
});

// 模式库详情页要把 automation 关掉的两样写出来：不然「建任务默认值」只写着档位与首个意图，
// 没人知道 CTF 任务为什么不弹覆盖提醒、为什么没有自动复测与报告会话。
test("模式库详情页写明模式关掉的自动化动作", () => {
  const detail = readFileSync(new URL("../app/(main)/function/modes/detail/page.tsx", import.meta.url), "utf8");
  assert.ok(has(detail, "mode.automation?.coverage === false ? ("), "覆盖度默认关的模式应显示说明");
  assert.ok(has(detail, "mode.automation?.auto_review === false ? ("), "不自动派生会话的模式应显示说明");
});

// 折叠空白后再比对，这样缩进/换行调整不会误判，但逻辑（哪个 setter、哪个守卫）必须一字不差。
const norm = (s) => s.replace(/\s+/g, " ").trim();
const has = (src, snippet) => norm(src).includes(norm(snippet));

// k1：CreateTaskSheet 常驻挂载，建完第二个任务若不复位档位/执行口径/SRC 收录规则，会沿用上一个
// 任务的值并随创建请求提交。复位块必须在 setEngagementMode("") 之后把这些都清回默认值。
test("k1: 新建任务成功后的复位块清空档位/执行口径/SRC 收录规则", () => {
  const page = tasksPage();
  assert.ok(
    has(
      page,
      'setEngagementMode(""); setTaskProfile("general"); setTaskStance("standard"); setSrcRules(""); setExtractingSrcRules(false);',
    ),
    "复位块应把 taskProfile/taskStance/srcRules/extractingSrcRules 一并复位",
  );
});

// k3：关「目标」列时表头隐藏但单元格仍渲染、关「漏洞」列时单元格隐藏但表头仍渲染，两侧数量不等
// 导致后面所有列错位。两处都要和各自的可见性开关一致地加 hidden 守卫。
test("k3: 目标单元格按 visibleColumns.goal 隐藏（与表头一致）", () => {
  const page = tasksPage();
  assert.ok(
    has(page, '"text-muted-foreground max-w-40 truncate", !visibleColumns.goal && "hidden", )} title={task.goal}'),
    '目标数据单元格必须加 !visibleColumns.goal && "hidden" 守卫，否则关列后错位',
  );
});

test("k3: 漏洞表头按 visibleColumns.findings 隐藏（与单元格一致）", () => {
  const page = tasksPage();
  assert.ok(
    has(page, '"text-center", !visibleColumns.findings && "hidden", )} title={translate("taskUI.severityBreakdown")}'),
    '漏洞表头必须加 !visibleColumns.findings && "hidden" 守卫，否则关列后错位',
  );
});
