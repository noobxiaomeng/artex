import { bulkChoiceAvailable, bulkDeleteReady, initialBulkChoice, taskWipeConfirmed } from "./repeater-bulk-delete.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 留档记录批量删除的范围判定（web-components-repeater-k1）：
// 打开对话框时曾经无条件兜底成「清空这个任务的留档」，三个单选框里只有一个受控且绑的是
// 「有没有勾选」而不是实际选项——没勾选、没填编号、标签页有归属任务时界面上一个选中项都看不到，
// 「确认删除」却可点，一点就把该任务的全部留档物理删除且不可恢复。

test("没勾选、没填编号时，即使有归属任务也不默认选「清空任务」", () => {
  assert.equal(initialBulkChoice(0, "", "12"), null);
});

test("默认选项取第一个确实可用的范围，绝不无条件兜底成 task", () => {
  assert.equal(initialBulkChoice(0, "", undefined), null);
  assert.equal(initialBulkChoice(3, "", "12"), "selected");
  assert.equal(initialBulkChoice(0, "12-19", "12"), "range");
  assert.equal(initialBulkChoice(0, "", "12"), null);
});

test("每个范围的可用性只看它自己的前提", () => {
  assert.equal(bulkChoiceAvailable("selected", 0, "12", "12"), false);
  assert.equal(bulkChoiceAvailable("selected", 2, "", undefined), true);
  assert.equal(bulkChoiceAvailable("range", 0, "  ", "12"), false);
  assert.equal(bulkChoiceAvailable("range", 0, "12", undefined), true);
  assert.equal(bulkChoiceAvailable("task", 0, "", undefined), false);
  assert.equal(bulkChoiceAvailable("task", 0, "", "12"), true);
  assert.equal(bulkChoiceAvailable(null, 5, "12", "12"), false);
});

test("清空任务要再手输一遍任务号才放行", () => {
  assert.equal(taskWipeConfirmed("12", ""), false);
  assert.equal(taskWipeConfirmed("12", "13"), false);
  assert.equal(taskWipeConfirmed("12", " 12 "), true);
  assert.equal(taskWipeConfirmed("12", "#12"), true);
  assert.equal(taskWipeConfirmed(undefined, "12"), false);
});

test("确认按钮：没选范围就禁用；清空任务还额外要求手输任务号", () => {
  // 出事的那一组：没勾选、没填编号、有归属任务 → 不选、禁用。
  assert.equal(bulkDeleteReady(null, 0, "", "12", ""), false);
  // 勾选了就能删。
  assert.equal(bulkDeleteReady("selected", 2, "", "12", ""), true);
  assert.equal(bulkDeleteReady("selected", 0, "", "12", ""), false);
  // 区间要填了编号。
  assert.equal(bulkDeleteReady("range", 0, "12", undefined, ""), true);
  assert.equal(bulkDeleteReady("range", 0, "", undefined, ""), false);
  // 清空任务：选了但没手输任务号 → 仍然禁用。
  assert.equal(bulkDeleteReady("task", 0, "", "12", ""), false);
  assert.equal(bulkDeleteReady("task", 0, "", "12", "12"), true);
  assert.equal(bulkDeleteReady("task", 0, "", undefined, "12"), false);
});

test("对话框三个单选框都受控、绑的是实际选项；不再无条件兜底成 task（源码钉子）", () => {
  const src = readFileSync(new URL("./repeater-records-sheet.tsx", import.meta.url), "utf8");
  // 三个 radio 各自的 checked 都绑 bulkChoice，不是「有没有勾选」。
  assert.match(src, /checked=\{bulkChoice === "selected"\}/);
  assert.match(src, /checked=\{bulkChoice === "range"\}/);
  assert.match(src, /checked=\{bulkChoice === "task"\}/);
  assert.doesNotMatch(src, /checked=\{checked\.size > 0\}/);
  // 打开对话框时不再无条件兜底成 "task"。
  assert.match(src, /setBulkChoice\(initialBulkChoice\(checked\.size, idFilter, taskId\)\)/);
  assert.doesNotMatch(src, /setBulkChoice\("task"\);\n\s*setBulkOpen\(true\)/);
  // 确认按钮走 bulkDeleteReady（含「清空任务」的手输任务号）。
  assert.match(
    src,
    /disabled=\{busy \|\| !bulkDeleteReady\(bulkChoice, checked\.size, idFilter, taskId, bulkTaskTyped\)\}/,
  );
  // 没选范围时不发请求。
  assert.match(src, /if \(!bulkChoice\) return;/);
});
