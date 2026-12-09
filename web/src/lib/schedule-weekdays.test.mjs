import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 「星期」多选的纯逻辑：任务创建表单用 7 个 Checkbox 替代原来的受控文本输入框
// （受控输入框逐键吞逗号、丢多位数，键盘构造不出多日列表）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { WEEKDAY_LABELS, normalizeWeekdays, toggleWeekday } = require("./schedule-weekdays.ts");

test("星期标签是周一到周日七个", () => {
  assert.deepEqual([...WEEKDAY_LABELS], ["周一", "周二", "周三", "周四", "周五", "周六", "周日"]);
});

test("勾选一天得到升序多日列表，再勾一次取消", () => {
  assert.deepEqual(toggleWeekday([6, 7], 1), [1, 6, 7]);
  assert.deepEqual(toggleWeekday([6, 7], 6), [7]);
  assert.deepEqual(toggleWeekday([], 3), [3]);
  assert.deepEqual(toggleWeekday([3], 3), []);
  // 多日列表能构造出来：从默认的 [6,7] 加上周一与周三。
  assert.deepEqual(toggleWeekday(toggleWeekday([6, 7], 1), 3), [1, 3, 6, 7]);
});

test("归一：只留 1..7 的整数、去重、升序；越界的勾选不改变列表", () => {
  assert.deepEqual(normalizeWeekdays([7, 1, 7, 3]), [1, 3, 7]);
  assert.deepEqual(normalizeWeekdays([0, 8, -1, 2.5, 4]), [4]);
  assert.deepEqual(toggleWeekday([1, 2], 0), [1, 2]);
  assert.deepEqual(toggleWeekday([1, 2], 9), [1, 2]);
});

test("任务创建表单的「星期」是 Checkbox 组，不再是受控文本输入框", () => {
  const page = readFileSync(new URL("../app/(main)/function/tasks/page.tsx", import.meta.url), "utf8");
  assert.match(page, /toggleWeekday/);
  assert.match(page, /WEEKDAY_LABELS\.map/);
  // 勾选走 toggleWeekday（增删一天、保持升序），不是把整个 weekdays 重算成别的形状。
  assert.match(page, /weekdays: toggleWeekday\(\s*schedule\.weekdays \?\? \[\],\s*day,?\s*\)/);
  // 老写法（value 回填 join(",") + onChange split(",").map(Number)）必须消失。
  assert.doesNotMatch(page, /value=\{\(schedule\.weekdays \?\? \[\]\)\.join\(","\)\}/);
  assert.doesNotMatch(page, /e\.target\.value\s*\n?\s*\.split\(","\)/);
});
