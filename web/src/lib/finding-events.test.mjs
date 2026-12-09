import { findingEventLine } from "./finding-events.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const statusLabel = (key) => ({ pending: "待处理", confirmed: "已确认", fixed: "已修复" })[key] ?? key;
const event = (fields) => ({
  id: "1",
  actor: "system",
  kind: "status_changed",
  from_value: "",
  to_value: "",
  evidence_version: 0,
  meta: {},
  created_at: "2026-12-02T01:00:00Z",
  ...fields,
});
const line = (fields) => findingEventLine(event(fields), statusLabel);

test("证据回验：一句话给出几分子几；全部找到是绿色，部分找到是琥珀色并列出没找到的，一个都没有是红色", () => {
  const all = line({
    kind: "evidence_verified",
    to_value: "all",
    meta: { verdict: "all", anchors: 7, matched: 7, mode: "warn", missing: [] },
  });
  assert.equal(all.title, "证据回验：7/7 个关键片段有出处");
  assert.equal(all.detail, "evidence 里的关键片段都能在本意图的工具输出或绑定流量里找到原文。");
  assert.equal(all.tone, "green");

  const partial = line({
    kind: "evidence_verified",
    to_value: "partial",
    meta: {
      verdict: "partial",
      anchors: 7,
      matched: 5,
      mode: "warn",
      missing: ["a.example.test/admin/config", "0123456789abcdef0123"],
    },
  });
  assert.equal(partial.title, "证据回验：5/7 个关键片段有出处");
  assert.equal(partial.detail, "没找到出处的片段：a.example.test/admin/config、0123456789abcdef0123");
  assert.equal(partial.tone, "amber");

  const none = line({
    kind: "evidence_verified",
    to_value: "none",
    meta: { verdict: "none", anchors: 7, matched: 0, mode: "warn", missing: ["x"] },
  });
  assert.equal(none.title, "证据回验：0/7 个关键片段有出处");
  assert.equal(none.detail, "没找到出处的片段：x");
  assert.equal(none.tone, "red");
});

test("证据回验：核对数字缺失或不是数字时按 0 算，界面上不出现 NaN", () => {
  assert.equal(
    line({ kind: "evidence_verified", to_value: "partial", meta: {} }).title,
    "证据回验：0/0 个关键片段有出处",
  );
  assert.equal(
    line({ kind: "evidence_verified", to_value: "none", meta: { anchors: "3", matched: 1, missing: "not-an-array" } })
      .detail,
    "evidence 里的关键片段在本意图的工具输出与绑定流量里都找不到原文。",
  );
  // 结论不是 all / none（包括没写、不认识的值）一律按「部分找到」显示：琥珀色、写明几个没找到。
  const odd = line({ kind: "evidence_verified", to_value: "weird", meta: { anchors: 3, matched: 1 } });
  assert.equal(odd.tone, "amber");
  assert.equal(odd.detail, "2 个关键片段没找到出处。");
});

test("处置状态、收录裁决：写出前后两个状态和是谁改的；没写从什么改来就不画箭头", () => {
  const status = line({ kind: "status_changed", from_value: "confirmed", to_value: "fixed" });
  assert.equal(status.title, "处置状态：已确认 → 已修复");
  assert.equal(status.detail, "（系统）");

  const intake = line({
    kind: "intake_changed",
    actor: "auto_intake",
    from_value: "unevaluated",
    to_value: "eligible",
    meta: { reason: "影响成立" },
  });
  assert.equal(intake.title, "收录裁决：未裁决 → 可收录");
  assert.equal(intake.detail, "影响成立（自动收录裁决）");

  assert.equal(line({ kind: "status_changed", to_value: "pending" }).title, "处置状态：待处理");
});

test("复测结论与登记：写出结论、是否转入人工复核、登记时的等级", () => {
  const retest = line({
    kind: "retest_verdict",
    actor: "retester",
    to_value: "not_reproduced",
    meta: { intake_routed: "needs_review" },
  });
  assert.equal(retest.title, "复测结论：未复现");
  assert.equal(retest.detail, "复测未复现，已转入人工复核（复测会话）");

  const created = line({
    kind: "created",
    actor: "worker",
    to_value: "high",
    meta: { name: "越权读取", vulnclass: "IDOR" },
  });
  assert.equal(created.title, "登记漏洞：越权读取");
  assert.equal(created.detail, "高危（执行者）");
});

test("不认识的 kind 原样显示，不丢", () => {
  const unknown = line({ kind: "exported", to_value: "a.docx" });
  assert.equal(unknown.title, "exported");
  assert.equal(unknown.detail, "a.docx");
});

test("漏洞详情页有「时间线」页签，挂的是 FindingTimeline", () => {
  const page = readFileSync(new URL("../app/(main)/function/findings/detail/page.tsx", import.meta.url), "utf8");
  assert.match(page, /<TabsTrigger value="timeline">\{ui\("finding\.timeline"\)\}<\/TabsTrigger>/);
  assert.match(page, /<FindingTimeline findingId=\{finding\.id\} \/>/);
  assert.match(page, /import \{ FindingTimeline \} from "@\/components\/finding-timeline";/);
});
