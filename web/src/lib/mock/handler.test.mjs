import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// mockRetestMessages 是「复测会话号 → 消息列表」的查表：advanceMockRetests 里按会话号直接 .push。
// 2026-12-02 的一次格式化把它从 {} 改成了 []：数组也是对象，类型检查放行，但键不存在时 .push 会直接崩。
// 这张表没有导出，只能在源码上钉一句。
test("演示模式：复测会话消息表用对象字面量初始化，不用数组", () => {
  const handler = readFileSync(new URL("./handler.ts", import.meta.url), "utf8");
  assert.match(handler, /const mockRetestMessages: Record<number, Activity\[\]> = \{\};/);
});
