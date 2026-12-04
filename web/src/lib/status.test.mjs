import { taskStatusLabel } from "./status.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("任务的超时状态按停止原因换字：无成果止损、空转止损、预算结算各有各的字；别的原因照状态本身显示", () => {
  assert.equal(taskStatusLabel("timeout", "no_result"), "无成果停止");
  assert.equal(taskStatusLabel("timeout", "idle"), "空转停止");
  assert.equal(taskStatusLabel("timeout", "budget"), "预算停止");
  assert.equal(taskStatusLabel("timeout", ""), "已超时");
  assert.equal(taskStatusLabel("timeout", undefined), "已超时");
});

test("停止原因只影响超时状态：运行中的任务就算带着原因也照状态本身显示", () => {
  assert.equal(taskStatusLabel("running", "idle"), "运行中");
  assert.equal(taskStatusLabel("running", "budget"), "运行中");
  assert.equal(taskStatusLabel("done", "no_result"), "已完成");
});
