import {
  BUDGET_MAX_CALLS,
  BUDGET_MAX_TOKENS,
  BUDGET_WAN,
  BUDGET_WARN_PERCENT,
  budgetCallsFromInput,
  budgetCountText,
  budgetDurationText,
  budgetLevel,
  budgetLimit,
  budgetPercent,
  budgetTokensFromWan,
  budgetTokenText,
  budgetWanFromTokens,
} from "./budget.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("边界与服务端一致：token 上限 1 万亿、调用数上限 1 亿、提醒线 80%、输入框按万", () => {
  assert.equal(BUDGET_MAX_TOKENS, 1_000_000_000_000);
  assert.equal(BUDGET_MAX_CALLS, 100_000_000);
  assert.equal(BUDGET_WARN_PERCENT, 80);
  assert.equal(BUDGET_WAN, 10_000);
});

test("服务端回显的限额：缺失或不认识的当 0（不限）；负数当 0；超上限的夹到上限", () => {
  assert.equal(budgetLimit(undefined, BUDGET_MAX_TOKENS), 0);
  assert.equal(budgetLimit(null, BUDGET_MAX_TOKENS), 0);
  assert.equal(budgetLimit("abc", BUDGET_MAX_TOKENS), 0);
  assert.equal(budgetLimit(0, BUDGET_MAX_CALLS), 0);
  assert.equal(budgetLimit(500, BUDGET_MAX_CALLS), 500);
  assert.equal(budgetLimit("20000", BUDGET_MAX_CALLS), 20000);
  assert.equal(budgetLimit(-5, BUDGET_MAX_CALLS), 0);
  assert.equal(budgetLimit(1_000_000_000_000_000, BUDGET_MAX_TOKENS), BUDGET_MAX_TOKENS);
});

test("token 限额换成输入框里的「万」：0 还是 0；不是整万的看最接近的万；缺失当 0", () => {
  assert.equal(budgetWanFromTokens(0), 0);
  assert.equal(budgetWanFromTokens(1_000_000_000), 100_000);
  assert.equal(budgetWanFromTokens(30_000_000), 3000);
  assert.equal(budgetWanFromTokens(15_000), 2);
  assert.equal(budgetWanFromTokens(undefined), 0);
  assert.equal(budgetWanFromTokens("abc"), 0);
});

test("输入框里的「万」换成 token：0 = 不限；到 1 万亿（1 亿万）；空、负数、小数、不是数字、超上限都判非法", () => {
  assert.equal(budgetTokensFromWan("0"), 0);
  assert.equal(budgetTokensFromWan(0), 0);
  assert.equal(budgetTokensFromWan("3000"), 30_000_000);
  assert.equal(budgetTokensFromWan(100_000), 1_000_000_000);
  assert.equal(budgetTokensFromWan(100_000_000), BUDGET_MAX_TOKENS);
  for (const bad of ["", " ", "-1", "1.5", "abc", "100000001", null, undefined, NaN]) {
    assert.equal(budgetTokensFromWan(bad), null, `${String(bad)} 应判非法`);
  }
});

test("输入框里的调用数：0 = 不限；到 1 亿的整数；空、负数、小数、不是数字、超上限都判非法", () => {
  assert.equal(budgetCallsFromInput("0"), 0);
  assert.equal(budgetCallsFromInput(0), 0);
  assert.equal(budgetCallsFromInput("500"), 500);
  assert.equal(budgetCallsFromInput(20000), 20000);
  assert.equal(budgetCallsFromInput(100_000_000), BUDGET_MAX_CALLS);
  for (const bad of ["", " ", "-1", "2.5", "abc", "100000001", null, undefined, NaN]) {
    assert.equal(budgetCallsFromInput(bad), null, `${String(bad)} 应判非法`);
  }
});

test("百分比：向下取整，花了就是 1% 起，封顶 100%；没有上限或没花是 0", () => {
  assert.equal(budgetPercent(620, 1000), 62);
  assert.equal(budgetPercent(0, 1000), 0);
  assert.equal(budgetPercent(1, 1000), 1);
  assert.equal(budgetPercent(1500, 1000), 100);
  assert.equal(budgetPercent(5, 0), 0);
  assert.equal(budgetPercent(999_999_999, 1_000_000_000), 99);
});

test("状态与服务端同一个口径：到 80% 提醒、到 100% 用尽；没有上限恒为 ok", () => {
  assert.equal(budgetLevel(100, 1000), "ok");
  assert.equal(budgetLevel(799, 1000), "ok");
  assert.equal(budgetLevel(800, 1000), "warn");
  assert.equal(budgetLevel(999, 1000), "warn");
  assert.equal(budgetLevel(1000, 1000), "exhausted");
  assert.equal(budgetLevel(1500, 1000), "exhausted");
  assert.equal(budgetLevel(9999, 0), "ok");
});

test("token 数的文字与服务端同一套：万以下千分位，往上「万」「亿」", () => {
  assert.equal(budgetTokenText(0), "0");
  assert.equal(budgetTokenText(9999), "9,999");
  assert.equal(budgetTokenText(9865), "9,865");
  assert.equal(budgetTokenText(10_000), "1 万");
  assert.equal(budgetTokenText(62_000_000), "6200 万");
  assert.equal(budgetTokenText(61_234_567), "6123 万");
  assert.equal(budgetTokenText(99_999_999), "10000 万");
  assert.equal(budgetTokenText(123_456_789), "1.2 亿");
  assert.equal(budgetTokenText(620_000_000), "6.2 亿");
  assert.equal(budgetTokenText(1_000_000_000), "10 亿");
  assert.equal(budgetTokenText(1_850_000_000), "18.5 亿");
});

test("调用数用千分位；时长按分钟取整，与服务端的写法一致", () => {
  assert.equal(budgetCountText(0), "0");
  assert.equal(budgetCountText(9865), "9,865");
  assert.equal(budgetCountText(10_000_000), "10,000,000");
  assert.equal(budgetDurationText(0), "0 分钟");
  assert.equal(budgetDurationText(59), "不足 1 分钟");
  assert.equal(budgetDurationText(600), "10 分钟");
  assert.equal(budgetDurationText(3600), "1 小时 0 分");
  assert.equal(budgetDurationText(5400), "1 小时 30 分");
  assert.equal(budgetDurationText(7200), "2 小时 0 分");
});
