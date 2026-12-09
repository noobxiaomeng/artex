import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 用量趋势图与同一卡片左侧的类型条必须同一口径：input_tokens 是毛输入（已含缓存），
// 三根 Bar 共用 stackId 直接堆毛输入 + 输出 + 缓存读会把缓存算两次。
// token-daily.ts 是纯 TS，用 ts-node 直接 require 真实实现。

const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { netInputTokens } = require("./token-daily.ts");
const { createAppI18n } = require("../i18n/instance.ts");

test("净输入 = 毛输入 − 缓存读，堆起来等于「毛输入 + 输出」", () => {
  // 缓存占比高的典型一天：input 1000 里 900 是缓存命中。
  const input = 1000;
  const cacheRead = 900;
  const output = 50;
  const net = netInputTokens(input, cacheRead);
  assert.equal(net, 100);
  // 柱高（三根堆叠）= 净输入 + 缓存读 + 输出 = 1050；左侧合计（毛输入 + 输出）也是 1050。
  assert.equal(net + cacheRead + output, input + output);
  // 旧画法（毛输入 + 输出 + 缓存读）会到 1950，缓存被算了两次。
  assert.notEqual(input + output + cacheRead, input + output);
});

test("净输入不会因为脏数据变负（cacheRead > input 时按 0 兜底）", () => {
  assert.equal(netInputTokens(100, 400), 0);
  assert.equal(netInputTokens(0, 0), 0);
});

test("仪表盘把趋势图数据换成净输入，并把图例改成「输入(未命中)」", async () => {
  const page = readFileSync(new URL("../app/(main)/dashboard/page.tsx", import.meta.url), "utf8");
  assert.match(page, /input: netInputTokens\(d\.input, d\.cacheRead\)/, "趋势图落的是净输入");
  assert.match(page, /<TokenTrendChart data=\{dailyTokenTrend\}/, "图吃的是净输入那份数据");
  assert.match(page, /input:\s*\{\s*label:\s*translate\("fixed\.netInput"\)/, "图例与左侧口径一致");
  const i18n = createAppI18n();
  assert.equal(i18n.t("fixed.netInput"), "输入(未命中)");
  await i18n.changeLanguage("en");
  assert.equal(i18n.t("fixed.netInput"), "Input (cache miss)");
  // 同一卡片左侧的「输入(未命中)」条也走同一个净输入函数：两处口径不能一个夹 0、一个不夹。
  assert.match(
    page,
    /value: netInputTokens\(displayedTokens\.input, displayedTokens\.cacheRead\)/,
    "左侧类型条也要用净输入（脏数据时不出负数）",
  );
  assert.doesNotMatch(page, /value: displayedTokens\.input - displayedTokens\.cacheRead/);
});
