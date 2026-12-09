import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 这些是「建任务」页面上的源码钉子：都是行为回归，没法脱离 React/DOM 直接跑，
// 只能对着真实源码校验关键写法还在（一旦被删/被改回，对应的用户可见 bug 就会回来）。
const tasksPage = () => readFileSync(new URL("../app/(main)/function/tasks/page.tsx", import.meta.url), "utf8");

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
