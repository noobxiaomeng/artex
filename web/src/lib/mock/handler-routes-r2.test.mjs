import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 第 2 轮补的用例。上一轮只钉住了 GET 那一路的归一，AI 提取规则那一路（POST /tasks/expand-goal）
// 在演示模式里会拿到 {ok:true}、r.expanded 是 undefined，写进 srcRulesText 后下一次渲染
// 在 .trim() / .length 上崩掉整页，而成功 toast 已经先弹出来了。

const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { mockHandle } = require("./handler.ts");

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("演示模式：POST /tasks/expand-goal 返回字符串 expanded，AI 提取规则不会把 undefined 写进 state", async () => {
  const res = await mockHandle(
    "POST",
    "/tasks/expand-goal",
    JSON.stringify({ goal: "https://example.com/src/rules", mode: "src-rules" }),
  );
  assert.ok(res && !Array.isArray(res), "expand-goal 必须是对象，不是写兜底的 {ok:true}");
  assert.equal(typeof res.expanded, "string", "expanded 必须是字符串（总览页会把它写进 srcRulesText 再 .trim()）");
  assert.ok(res.expanded.trim().length > 0, "演示模式也要给出一份可编辑的政策卡正文");
});

test("演示模式：expand-goal 沿用后端的入参校验（goal 必填、规则模式 6000 字上限）", async () => {
  await assert.rejects(
    () => mockHandle("POST", "/tasks/expand-goal", JSON.stringify({ goal: "   ", mode: "src-rules" })),
    /goal/,
  );
  await assert.rejects(
    () => mockHandle("POST", "/tasks/expand-goal", JSON.stringify({ goal: "x".repeat(6001), mode: "src-rules" })),
    /太长|6000/,
  );
});

test("演示模式：总览页两条写入路径都把结果归一成字符串", () => {
  const tab = read("../../app/(main)/function/tasks/detail/_tabs/overview-tab.tsx");
  // GET 那一路
  assert.match(tab, /setSrcRulesText\(typeof resp\?\.src_rules === "string" \? resp\.src_rules : ""\)/);
  // AI 提取那一路：漏了它，演示模式点「AI 提取规则」→ 成功 toast → 整页崩
  assert.match(
    tab,
    /setSrcRulesText\(typeof r\?\.expanded === "string" \? r\.expanded : ""\)/,
    "extractSrcRules 的写回也要归一",
  );
  assert.doesNotMatch(tab, /setSrcRulesText\(r\.expanded\)/);
});
