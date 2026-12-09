import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 发现页「按任务分组」视图的请求参数必须与平铺列表 / 资产树 / 导出同一口径：
// page.tsx 里 api.findingGroups({...}) 漏传 intake 时，组头计数、严重度徽章、
// finding_total 与展开后的成员（走 findingCases，带 intake）对不上。
// page.tsx 依赖 React/路径别名，这里按源码守卫（同 api.test.mjs 的做法）。
const pageSource = readFileSync(new URL("../app/(main)/function/findings/page.tsx", import.meta.url), "utf8");

test("发现页 findingGroups 入参带 intake，与平铺/资产树/导出同口径", () => {
  const start = pageSource.indexOf("api.findingGroups({");
  assert.ok(start > 0, "找不到 api.findingGroups 调用");
  const end = pageSource.indexOf("})", start);
  assert.ok(end > start, "找不到 api.findingGroups 调用的结尾");
  const args = pageSource.slice(start, end);
  assert.match(args, /(^|[\s{,])intake(,|\s*:)/, `findingGroups 入参缺 intake：${args}`);
});
