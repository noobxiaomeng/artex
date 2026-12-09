import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 第 2 轮复审的改进项：sync 页的 reload（Enter / 刷新按钮）在 page>1 时，
// setPage(1) 还没生效就自己调 load()，闭包里还是旧 page → 先发一次旧页请求，
// effect 随后再发一次新页请求。序号会丢掉旧结果，但后端每次都新建一个 MCP 会话，
// 与「减少请求」的目标相反。改成 reload 只改状态，请求统一由 effect 发。

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("资产同步页：reload 只改 page / 防抖搜索词，请求统一由 effect 发（不自己调 load）", () => {
  const page = read("../app/(main)/function/sync/page.tsx");
  const reloadBody = page.match(/const reload = React\.useCallback\(\(\) => \{[\s\S]*?\}, \[[^\]]*\]\);/);
  assert.ok(reloadBody, "要能找到 reload 的定义");
  assert.doesNotMatch(reloadBody[0], /\bload\(\)/, "reload 不该直接调 load（闭包里的 page 还是旧值，会多发一次）");
  assert.match(reloadBody[0], /setPage\(1\)/, "reload 要负责把 page 归 1");
  assert.match(reloadBody[0], /setDebouncedSearch\(search\)/, "reload 要同步防抖搜索词");
  // 三样都已经是目标值时（page 已是 1、搜索词已同步）刷新仍要能重查：靠一个计数让 effect 重跑。
  assert.match(page, /const \[refreshTick, setRefreshTick\] = React\.useState\(0\);/);
  assert.match(
    page,
    /React\.useEffect\(\(\) => \{\s*\n\s*load\(\);\s*\n\s*\}, \[load, refreshTick\]\);/,
    "effect 要依赖 refreshTick",
  );
  // Enter 的处理里不该再单独 setPage(1)（reload 自己会做，重复设置会让判断失真）。
  const enter = page.match(/onKeyDown=\{\(e\) => \{\s*\n\s*if \(e\.key === "Enter"\) \{([\s\S]*?)\}\s*\n\s*\}\}/);
  assert.ok(enter, "要能找到 Enter 的处理");
  assert.doesNotMatch(enter[1], /setPage\(1\)/, "Enter 里不该再单独 setPage(1)");
  assert.match(enter[1], /reload\(\)/);
});
