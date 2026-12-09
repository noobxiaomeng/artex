import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 分页器的纯函数层（web/src/lib/pagination-summary.ts）。审批分页接口有界计数：
// 超过阈值时 total 等于阈值、total_exact=false，前端必须显示「N+」而不是精确页数。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { PAGINATION_ESTIMATE_HINT, paginationSummary } = require("./pagination-summary.ts");

test("不传 totalExact 时与改造前一字不差：精确总数、无提示", () => {
  const s = paginationSummary({ page: 1, pageSize: 10, total: 12 });
  assert.equal(s.estimated, false);
  assert.equal(s.totalPages, 2);
  assert.equal(s.totalText, "共 12 条");
  assert.equal(s.rangeText, "1–10 / 共 12 条");
  assert.equal(s.hint, "");
});

test("totalExact=true 与不传等价", () => {
  const a = paginationSummary({ page: 2, pageSize: 10, total: 25 });
  const b = paginationSummary({ page: 2, pageSize: 10, total: 25, totalExact: true });
  assert.deepEqual(b, a);
});

test("估算态：总数显示 N+，页数按阈值算，并给出提示", () => {
  const s = paginationSummary({ page: 1, pageSize: 100, total: 5000, totalExact: false });
  assert.equal(s.estimated, true);
  assert.equal(s.totalPages, 50); // 5000 / 100，不凭空多出页
  assert.equal(s.totalText, "共 5000+ 条");
  assert.equal(s.hint, PAGINATION_ESTIMATE_HINT);
  assert.equal(s.rangeText, "1–100 / 共 5000+ 条");
});

test("估算态的最后一页末条也带 +：5000 只是下限", () => {
  const s = paginationSummary({ page: 50, pageSize: 100, total: 5000, totalExact: false });
  assert.equal(s.safePage, 50);
  assert.equal(s.rangeText, "4901–5000+ / 共 5000+ 条");
});

test("精确态的最后一页末条不带 +", () => {
  const s = paginationSummary({ page: 3, pageSize: 10, total: 25 });
  assert.equal(s.rangeText, "21–25 / 共 25 条");
});

test("空结果：0 条、无区间文字", () => {
  const s = paginationSummary({ page: 1, pageSize: 20, total: 0 });
  assert.equal(s.totalPages, 1);
  assert.equal(s.totalText, "共 0 条");
  assert.equal(s.rangeText, "");
});

test("页码越界时夹到有效页（与组件原逻辑一致）", () => {
  const s = paginationSummary({ page: 99, pageSize: 10, total: 12 });
  assert.equal(s.safePage, 2);
  assert.equal(s.rangeText, "11–12 / 共 12 条");
});
