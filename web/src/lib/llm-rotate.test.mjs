import { resolutionBadgeLabel, resolutionBadgeTitle, rotatingNames, taskHeadLabel } from "./llm-rotate.ts";
import assert from "node:assert/strict";
import test from "node:test";

const base = {
  name: "me1",
  format: "openai-responses",
  model: "deepseek-flash",
  source: "task_chain",
  available: true,
};

test("不轮转时标识照旧写配置名", () => {
  assert.equal(resolutionBadgeLabel(base), "me1");
  // 只剩一个候选 = 没什么可轮转，照旧写配置名
  assert.equal(resolutionBadgeLabel({ ...base, rotating: ["me1"] }), "me1");
  // 环境配置可能没有名字，退回 model id
  assert.equal(resolutionBadgeLabel({ ...base, name: "", model: "gpt-x" }), "gpt-x");
});

test("轮转时标识写「轮转 ×N」，提示里列出全部配置", () => {
  const r = { ...base, rotating: ["me1", "me2", "me3"] };
  assert.equal(resolutionBadgeLabel(r), "轮转 ×3");
  assert.equal(resolutionBadgeTitle(r), "全员轮转：me1 / me2 / me3 / deepseek-flash");
});

test("不轮转时的提示是「配置名 / 模型」", () => {
  assert.equal(resolutionBadgeTitle(base), "me1 / deepseek-flash");
});

test("rotatingNames：两个及以上才算轮转，否则 null", () => {
  assert.deepEqual(rotatingNames({ ...base, rotating: ["me1", "me2"] }), ["me1", "me2"]);
  assert.equal(rotatingNames({ ...base, rotating: ["me1"] }), null);
  assert.equal(rotatingNames(base), null);
});

test("任务页头部：链耗尽优先，其次「全员轮转」（不带个数），再是当前配置", () => {
  assert.equal(taskHeadLabel({ exhausted: true, rotating: ["a", "b"], fallback: "a" }), "配置链已耗尽");
  assert.equal(taskHeadLabel({ exhausted: false, rotating: ["a", "b", "c"], fallback: "a" }), "全员轮转");
  assert.equal(taskHeadLabel({ exhausted: false, rotating: ["a"], fallback: "a" }), "a");
  assert.equal(taskHeadLabel({ exhausted: false, rotating: null, fallback: "跟随默认配置" }), "跟随默认配置");
});
