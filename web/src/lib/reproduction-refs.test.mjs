import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 结构化复现步骤的引用回写：与漏洞情报的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { reproductionReplayId, reproductionTrafficId } = require("./reproduction-refs.ts");

test("复现步骤回写 traffic_id：取快照的 source_traffic_id，不取绑定行主键 binding_id", () => {
  // 读接口的典型形状：traffic_id 与 traffic.source_traffic_id 同值，binding_id 是另一个 ID 空间。
  const step = {
    traffic_id: "x-1",
    proves: "越权",
    traffic: {
      binding_id: "b-f-921-x-1",
      source_traffic_id: "x-1",
      role: "proof",
      method: "GET",
      url: "https://demo.test/a",
      status: 200,
    },
  };
  assert.equal(reproductionTrafficId(step), "x-1");
  // 关键回归：绝不能是 binding_id（写侧只认 source_traffic_id，用错就 422）。
  assert.notEqual(reproductionTrafficId(step), "b-f-921-x-1");
});

test("复现步骤回写 traffic_id：摘要缺 source_traffic_id 时退回步骤自带的 traffic_id", () => {
  const step = {
    traffic_id: "x-9",
    proves: "越权",
    // 老接口 / 坏数据：摘要还在但没有 source_traffic_id。
    traffic: { binding_id: "b-x-9", role: "proof", method: "GET", url: "https://demo.test/a", status: 200 },
  };
  assert.equal(reproductionTrafficId(step), "x-9");
});

test("复现步骤回写 traffic_id：没有摘要时用步骤自带的值；都没有是 undefined", () => {
  assert.equal(reproductionTrafficId({ traffic_id: "x-3", proves: "p" }), "x-3");
  assert.equal(reproductionTrafficId({ proves: "p" }), undefined);
});

test("复现步骤回写 replay_id：留档摘要优先，其次步骤自带", () => {
  assert.equal(
    reproductionReplayId({ proves: "p", replay_id: 5, replay: { id: 9, method: "GET", url: "u", status: 200 } }),
    9,
  );
  assert.equal(reproductionReplayId({ proves: "p", replay_id: 5 }), 5);
  assert.equal(reproductionReplayId({ proves: "p" }), undefined);
});

test("交付编辑对话框的调用点走 reproductionTrafficId（源码钉子）", () => {
  // 纯函数测不到调用点：把 :53 改回 step.traffic.binding_id 时这条会红。
  const editor = readFileSync(new URL("../components/delivery/finding-delivery-editor.tsx", import.meta.url), "utf8");
  assert.match(editor, /traffic_id: reproductionTrafficId\(step\),/);
  assert.doesNotMatch(editor, /traffic_id: step\.traffic \? step\.traffic\.binding_id/);
});
