import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

// 绑定流量弹窗：改筛选只 setPage(0) 而不清空已选，会把被筛掉、界面已不可见的流量继续算进
// 「已选 N 条」并随 save() 一起绑成证据，且这些项在该筛选下无法反选。三个筛选处理器（host /
// 方法 / 关键词）都必须在重置页码的同时把已选集合清空。
const picker = () => readFileSync(new URL("../components/traffic-picker-dialog.tsx", import.meta.url), "utf8");
const norm = (s) => s.replace(/\s+/g, " ").trim();

test("改 host 时清空已选", () => {
  assert.ok(
    norm(picker()).includes(norm("setHost(e.target.value); setSelected(new Set()); setPage(0);")),
    "host 筛选处理器应同时 setSelected(new Set())",
  );
});

test("改请求方法时清空已选", () => {
  assert.ok(
    norm(picker()).includes(norm("setMethod(v); setSelected(new Set()); setPage(0);")),
    "方法筛选处理器应同时 setSelected(new Set())",
  );
});

test("改关键词时清空已选", () => {
  assert.ok(
    norm(picker()).includes(norm("setQuery(e.target.value); setSelected(new Set()); setPage(0);")),
    "关键词筛选处理器应同时 setSelected(new Set())",
  );
});
