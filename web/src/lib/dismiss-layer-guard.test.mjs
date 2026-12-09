import { shouldCloseOnInteractOutside } from "./utils.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 抽屉/对话框的「点外部要不要关」判定是一条可以脱离 DOM 直接校验的纯规则：
// 只有点击落在遮罩本身、且没有 Radix 弹层开着，才放行关闭；其余一律挡掉（只收弹层，不关自身）。
test("点遮罩、无弹层开着 → 放行关闭", () => {
  assert.equal(shouldCloseOnInteractOutside(true, false), true);
});

test("点遮罩、有弹层开着 → 挡掉（只收弹层，不关自身）", () => {
  assert.equal(shouldCloseOnInteractOutside(true, true), false);
});

test("点的不是遮罩（弹层里的选项、抽屉外、焦点移动）→ 挡掉", () => {
  assert.equal(shouldCloseOnInteractOutside(false, false), false);
  assert.equal(shouldCloseOnInteractOutside(false, true), false);
});

// Sheet 必须真的挂上这道守卫，且遮罩选择器是 sheet-overlay（照抄 dialog-overlay 永远不命中，
// 遮罩就关不掉）。这条挡住的正是「抽屉内 Select 开着时点遮罩 → 抽屉被连带关闭、表单丢失」的回归。
test("SheetContent 挂上 onInteractOutside 守卫并认 sheet-overlay", () => {
  const sheet = readFileSync(new URL("../components/ui/sheet.tsx", import.meta.url), "utf8");
  assert.match(sheet, /onInteractOutside=\{\(e\) => \{/);
  assert.match(sheet, /shouldCloseOnInteractOutside\(/);
  assert.match(sheet, /data-slot='sheet-overlay'/);
  assert.doesNotMatch(sheet, /data-slot='dialog-overlay'/);
  assert.match(sheet, /onInteractOutside\?\.\(e\)/);
});
