import { trafficTotalCount } from "./traffic-total.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 仪表盘 GET /traffic 只取最新 50 条（dashboard/page.tsx 的 api.traffic(0, 50)），
// 后端另回 count = 全量录制条数、total = 当前过滤命中条数（server/server.go:4110-4119）。
test("有后端 count 时用它，超过已加载的 50 条也照样显示真实总数", () => {
  assert.equal(trafficTotalCount(137, 50), 137);
  assert.equal(trafficTotalCount(50, 50), 50);
  assert.equal(trafficTotalCount(0, 0), 0);
});

test("count 缺失（旧后端 / 字段没下发）时退回已加载条数", () => {
  assert.equal(trafficTotalCount(null, 50), 50);
  assert.equal(trafficTotalCount(undefined, 12), 12);
  assert.equal(trafficTotalCount(Number.NaN, 7), 7);
});

test("负数这类非法 count 不拿来显示", () => {
  assert.equal(trafficTotalCount(-1, 42), 42);
});

// 光有纯函数不够：仪表盘两处卡片必须真的接上它，且把后端 count 存进状态。
test("仪表盘把后端 count 存进 trafficTotal，两张流量卡片都用它而不是已加载条数", () => {
  const page = readFileSync(new URL("../app/(main)/dashboard/page.tsx", import.meta.url), "utf8");
  assert.match(page, /const \[trafficTotal, setTrafficTotal\] = React\.useState<number \| null>\(null\);/);
  assert.match(page, /setTrafficTotal\(traf\.count \?\? null\);/, "拿到 traffic 响应时要记下 count");
  assert.match(
    page,
    /const trafficCount = trafficTotalCount\(trafficTotal, traffic\.length\);/,
    "页面要经纯函数取总数",
  );
  assert.equal(page.match(/\{traffic\.length\}/g), null, "不能再有直接拿 traffic.length 当总数的渲染");
  assert.match(page, /tabular-nums">\{trafficCount\}</, "「流量交互」卡片的值要用 trafficCount");
  assert.match(page, /sub=\{translate\("overview\.requestCount", \{ count: trafficCount \}\)\}/, "「流量状态码」副标题要用 trafficCount");
});
