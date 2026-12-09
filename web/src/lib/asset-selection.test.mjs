import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 资产页「删除已选」的展示层：与漏洞情报的测试同一种加载方式（Node 20 也能跑）。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { assetDisplayLabel, assetKindLabel, assetSelectionPreview } = require("./asset-selection.ts");

test("资产显示名：挑最能认出它的一项；都空时退回编号（确认框不能只报条数）", () => {
  assert.equal(assetDisplayLabel({ id: 1, domain: "app.example.test" }), "app.example.test");
  assert.equal(assetDisplayLabel({ id: 2, ip: "10.0.0.5" }), "10.0.0.5");
  assert.equal(assetDisplayLabel({ id: 3, url: "https://x.test/a" }), "https://x.test/a");
  assert.equal(assetDisplayLabel({ id: 4, domain: "   ", ip: "10.0.0.6" }), "10.0.0.6");
  assert.equal(assetDisplayLabel({ id: 7 }), "资产 #7");
});

test("删除确认框的清单：前几条逐条列出、其余报条数；全列出来时没有省略文案", () => {
  const five = ["a", "b", "c", "d", "e"];
  assert.deepEqual(assetSelectionPreview(five, 5), { shown: five, rest: 0, restText: "" });
  const many = ["a", "b", "c", "d", "e", "f", "g"];
  const preview = assetSelectionPreview(many, 5);
  assert.deepEqual(preview.shown, five);
  assert.equal(preview.rest, 2);
  assert.equal(preview.restText, "…等 7 条");
  // 空项丢掉；limit 非法时退回 5。
  assert.deepEqual(assetSelectionPreview(["a", "", "  ", "b"], 2).shown, ["a", "b"]);
  assert.equal(assetSelectionPreview(["a", "b", "c"], 0).shown.length, 3);
});

test("资产类型短标签：认得出的翻成中文，认不出的原样", () => {
  assert.equal(assetKindLabel("root_domain"), "根域名");
  assert.equal(assetKindLabel("ip"), "IP");
  assert.equal(assetKindLabel("weird"), "weird");
  assert.equal(assetKindLabel(undefined), "");
});

test("资产页：改检索词 / 每页条数会清空勾选；删除确认框逐条列资产；工具栏有取消选择（源码钉子）", () => {
  const page = readFileSync(new URL("../app/(main)/function/assets/page.tsx", import.meta.url), "utf8");
  // 勾选随 [tab, size, query] 一起清空（改检索词 / 每页条数不再保留上一批看不见的勾选）。
  assert.match(
    page,
    /React\.useEffect\(\(\) => \{\s*setPage\(0\);\s*setSelected\(new Set\(\)\);\s*\}, \[tab, size, query\]\);/,
  );
  // 确认框按打开时的行快照列资产名（跨页勾选的也能认出来）。
  assert.match(page, /setDeleteLabels\(/);
  assert.match(page, /assetSelectionPreview\(deleteLabels\)/);
  assert.match(page, /\{deletePreview\.shown\.map\(/);
  // 工具栏有「取消选择」入口。
  assert.match(page, /const cancelSelection = \(\) => setSelected\(new Set\(\)\);/);
  assert.match(page, /onClick=\{cancelSelection\}/);
  assert.match(page, /取消选择/);
});
