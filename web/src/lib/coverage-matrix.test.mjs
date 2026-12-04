import {
  ASSET_TYPE_LABEL,
  COVERAGE_STATUS_CLASS,
  COVERAGE_STATUS_LABEL,
  COVERAGE_STATUSES,
  coverageDimensionRows,
  coverageHeadline,
  gapText,
  reflectionLine,
} from "./coverage-matrix.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const zeroRow = (dimension, label) => ({
  dimension,
  label,
  total: 0,
  untested: 0,
  open: 0,
  running: 0,
  done: 0,
  zero_yield: 0,
  finding: 0,
});

test("六个格子状态都有中文标签与固定的配色，顺序固定", () => {
  assert.deepEqual([...COVERAGE_STATUSES], ["untested", "open", "running", "done", "zero_yield", "finding"]);
  for (const status of COVERAGE_STATUSES) {
    assert.ok(COVERAGE_STATUS_LABEL[status], `${status} 应有标签`);
    assert.ok(COVERAGE_STATUS_CLASS[status], `${status} 应有配色`);
  }
  assert.equal(COVERAGE_STATUS_LABEL.zero_yield, "零产出");
  assert.equal(COVERAGE_STATUS_CLASS.finding, "font-medium text-destructive");
});

test("表格的行按服务端给的维度目录排；目录里有、汇总里没有的维度补零行", () => {
  const data = {
    enabled: true,
    assets: 3,
    tested: 1,
    in_progress: 0,
    untested_assets: 2,
    findings: 0,
    dimensions: [
      { id: "authz", label: "越权", active: true },
      { id: "recon", label: "侦察", active: true },
      { id: "other", label: "未分类", active: false },
    ],
    by_dimension: [
      {
        dimension: "recon",
        label: "侦察",
        total: 3,
        untested: 2,
        open: 1,
        running: 0,
        done: 0,
        zero_yield: 0,
        finding: 0,
      },
    ],
    cells: [],
    top_gaps: [],
    reflections: [],
  };
  const rows = coverageDimensionRows(data);
  assert.equal(rows.length, 3);
  assert.deepEqual(rows[0], zeroRow("authz", "越权"));
  assert.equal(rows[1].untested, 2);
  assert.deepEqual(rows[2], zeroRow("other", "未分类"));
});

test("接口关着或没给列表时，表格是空的而不是报错", () => {
  assert.deepEqual(
    coverageDimensionRows({ enabled: false, assets: 0, tested: 0, in_progress: 0, untested_assets: 0, findings: 0 }),
    [],
  );
  assert.deepEqual(
    coverageDimensionRows({
      enabled: true,
      assets: 0,
      tested: 0,
      in_progress: 0,
      untested_assets: 0,
      findings: 0,
      dimensions: null,
      by_dimension: null,
    }),
    [],
  );
});

test("标题一句话说清资产层的三个数", () => {
  assert.equal(
    coverageHeadline({ assets: 12, tested: 5, in_progress: 2, untested_assets: 5 }),
    "12 个资产：已测 5、进行中 2、未测 5",
  );
});

test("缺口一句话：维度 × 资产类型、未测数、样本；样本少于未测数时带「等」", () => {
  assert.equal(
    gapText({
      dimension: "authz",
      label: "越权",
      asset_type: "endpoint",
      untested: 1,
      samples: ["a.example/api"],
      score: 9,
    }),
    "越权 × 接口：1 个未测：a.example/api",
  );
  assert.equal(
    gapText({
      dimension: "ssrf",
      label: "SSRF",
      asset_type: "subdomain",
      untested: 7,
      samples: ["a.example", "b.example", "c.example"],
      score: 12,
    }),
    "SSRF × 子域名：7 个未测：a.example、b.example、c.example 等",
  );
  assert.equal(
    gapText({ dimension: "rce", label: "命令执行", asset_type: "widget", untested: 2, score: 2 }),
    "命令执行 × widget：2 个未测",
  );
  assert.equal(ASSET_TYPE_LABEL.subdomain, "子域名");
});

test("反思一行：意图号、维度、终态、原因、教训；不认识的维度 / 终态 / 原因原样显示", () => {
  assert.equal(
    reflectionLine({
      intent_id: 12,
      dimension: "upload",
      label: "文件上传",
      state: "exhausted",
      reason: "budget",
      lesson: "用到上限仍无产出。",
    }),
    "#12 文件上传 · exhausted（预算用尽）：用到上限仍无产出。",
  );
  assert.equal(
    reflectionLine({ intent_id: 3, dimension: "widget", state: "paused", reason: "some_new_reason", lesson: "x" }),
    "#3 widget · paused（some_new_reason）：x",
  );
  // 维度的中文名由服务端随反思带出（label）；没带就显示维度 id。
  assert.equal(reflectionLine({ intent_id: 4, dimension: "recon", state: "done", lesson: "y" }), "#4 recon · done：y");
  assert.equal(
    reflectionLine({ intent_id: 5, dimension: "other", state: "blocked", reason: "model_error", lesson: "z" }),
    "#5 未分类 · blocked（模型调用失败）：z",
  );
});

// 界面按钮接没接上，纯函数测不到；这里直接核对组件源码的接线（阶段 4 审查 S-04：刷新按钮点了不重新取数）。
test("覆盖页签「维度覆盖」区块的刷新计数接在取数 effect 的依赖上", () => {
  const source = readFileSync(
    new URL("../app/(main)/function/tasks/detail/_tabs/coverage-matrix-section.tsx", import.meta.url),
    "utf8",
  );
  const state = /const \[(\w+), setReloads\] = React\.useState\(0\)/.exec(source);
  assert.ok(state, "应有一个刷新计数状态");
  assert.ok(!state[1].startsWith("_"), `刷新计数 ${state[1]} 不能是没人用的变量`);
  const deps = /\}, \[([^\]]*)\]\);/.exec(source);
  assert.ok(deps, "取数的 effect 应有依赖数组");
  const list = deps[1].split(",").map((item) => item.trim());
  assert.ok(list.includes(state[1]), `取数 effect 的依赖里要有 ${state[1]}，实际 [${list.join(", ")}]`);
  assert.ok(list.includes("taskId"), "任务号变了也要重新取数");
  assert.match(source, /onClick=\{\(\) => setReloads\(\(n\) => n \+ 1\)\}/);
});
