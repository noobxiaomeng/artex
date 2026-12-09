import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 覆盖图接口的条数上限（后端 db.BuildCoverageGraph 的 coverageGraphNodeLimit）只有配上
// 界面的「已截断」提示才完整：用户看到的是前缀，统计数字也只覆盖已加载的部分。这里钉住
// 接线——类型里有 truncated、取数时写进 state、统计面板把它显示出来。
const tab = readFileSync(
  new URL("../app/(main)/function/tasks/detail/_tabs/coverage-graph-tab.tsx", import.meta.url),
  "utf8",
);
const types = readFileSync(new URL("./types.ts", import.meta.url), "utf8");

test("覆盖图类型带 truncated，取数时写进 state，统计面板提示已截断", () => {
  assert.match(
    types,
    /interface CoverageGraphData \{[\s\S]*?truncated\?: boolean;/,
    "CoverageGraphData 应有 truncated",
  );
  assert.match(tab, /setTruncated\(g\.truncated === true\)/, "取数时应把 truncated 写进 state");
  assert.match(tab, /\{truncated && \(/, "统计面板应按 truncated 决定是否提示");
  assert.match(tab, /<UIText message="supplement\.graphTruncatedNotice" \/>/, "统计面板应使用截断提示的真实字典键");
  const messages = readFileSync(new URL("../i18n/supplement-ui-messages.ts", import.meta.url), "utf8");
  assert.match(messages, /已截断：仅显示部分节点，统计数字不代表完整图谱。/);
});
