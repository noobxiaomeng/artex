import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// api.ts 依赖路径别名（@/lib/…），这个测试环境加载不了；「不存在（404）」的判断只做源码层面的守卫。
const source = readFileSync(new URL("./api.ts", import.meta.url), "utf8");

// 演示模式的 mock 抛的不是 ApiError（见 errorStatus 的说明）：按类名判 404 时，演示模式下「还没有复现」
// 会变成报错而不是空。界面判断「不存在」一律走 errorStatus。
test("findingReproduction 用 errorStatus 判 404，不认 ApiError 类名", () => {
  const start = source.indexOf("findingReproduction: async");
  assert.ok(start > 0, "找不到 findingReproduction");
  const end = source.indexOf("setFindingReproduction:", start);
  assert.ok(end > start, "找不到 findingReproduction 的结尾");
  const body = source.slice(start, end);
  assert.match(body, /errorStatus\(err\) === 404/);
  assert.doesNotMatch(body, /instanceof ApiError/);
});
