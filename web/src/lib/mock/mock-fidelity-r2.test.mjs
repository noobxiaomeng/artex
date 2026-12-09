import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 第 2 轮复审提的保真度 / 竞态细节。演示模式的 mock 不要求逐字节复刻后端，
// 但「点一下列表状态不跟着变」这种差异会让人以为是真 bug，所以把后端的联动规则照抄过来。

const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { mockHandle } = require("./handler.ts");

const read = (rel) => readFileSync(new URL(rel, import.meta.url), "utf8");

test("演示模式：收录裁决 rejected 联动置 ignored，eligible 再撤销自动忽略（与 db/findings.go 一致）", async () => {
  const list = await mockHandle("GET", "/exploration/findings");
  const target = list.find((f) => f.status === "pending");
  assert.ok(target, "演示数据里要有一条 pending 的漏洞");

  // rejected：pending → ignored（平台不收=忽略），并记 intake_decided_at
  await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids: [target.id], intake_status: "rejected", intake_reason: "无影响证明" }),
  );
  let row = (await mockHandle("GET", "/exploration/findings")).find((f) => f.id === target.id);
  assert.equal(row.status, "ignored", "rejected 要把 pending 置 ignored，否则列表状态与真后端不一致");
  assert.equal(row.intake_status, "rejected");

  // eligible：撤销上一步的自动忽略（ignored + 自动标记 → pending）
  await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids: [target.id], intake_status: "eligible" }),
  );
  row = (await mockHandle("GET", "/exploration/findings")).find((f) => f.id === target.id);
  assert.equal(row.status, "pending", "eligible 要撤销自动忽略，人工置的 ignored 才不回退");
});

test("演示模式：人工置的 ignored 不会被 eligible 自动撤销（只回退自动忽略的那批）", async () => {
  const list = await mockHandle("GET", "/exploration/findings");
  const target = list.find((f) => f.status !== "ignored");
  assert.ok(target);

  await mockHandle(
    "POST",
    "/exploration/findings/batch-status",
    JSON.stringify({ ids: [target.id], status: "ignored" }),
  );
  await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids: [target.id], intake_status: "eligible" }),
  );
  const row = (await mockHandle("GET", "/exploration/findings")).find((f) => f.id === target.id);
  assert.equal(row.status, "ignored", "人工置的 ignored 不该被 eligible 回退");
});

test("演示模式：batch-status 清掉自动忽略标记（人工改了状态就以人工为准）", async () => {
  const list = await mockHandle("GET", "/exploration/findings");
  const target = list.find((f) => f.status === "pending");
  assert.ok(target);
  // 1) 不收录 → 自动置 ignored（打上自动标记）
  await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids: [target.id], intake_status: "rejected" }),
  );
  // 2) 人工又把它置回 ignored（此刻是人工决定，标记必须被清掉）
  await mockHandle(
    "POST",
    "/exploration/findings/batch-status",
    JSON.stringify({ ids: [target.id], status: "ignored" }),
  );
  // 3) 再裁决可收录：标记没清掉的话这里会被自动拉回 pending
  await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids: [target.id], intake_status: "eligible" }),
  );
  const row = (await mockHandle("GET", "/exploration/findings")).find((f) => f.id === target.id);
  assert.equal(row.status, "ignored", "batch-status 已经人工定过，eligible 不该再改状态");
});

test("演示模式：src-rules 与删除沿用真后端的边界（20000 字上限、任务/漏洞不存在）", async () => {
  await assert.rejects(
    () => mockHandle("PUT", "/tasks/t-acme-web/src-rules", JSON.stringify({ src_rules: "x".repeat(20001) })),
    /20000/,
  );
  await assert.rejects(() => mockHandle("GET", "/tasks/no-such-task/src-rules"), /任务不存在/);
  await assert.rejects(() => mockHandle("DELETE", "/exploration/findings/no-such-finding"), /不存在|not found/);
});

test("交付向导：分批循环里每轮都看 alive，切走任务后不再继续发剩余批次", () => {
  const builder = read("../../components/delivery/report-builder.tsx");
  // 分批后请求数变多：只在外层判 alive，任务切走后剩余批次还会发出去。
  const loop = builder.match(/for \(const batch of batches\) \{([\s\S]{0,400}?)\n\s*\}/);
  assert.ok(loop, "要能找到分批循环");
  assert.match(
    loop[1],
    /if \(!alive \|\| mine !== loadSeq\.current\) return;/,
    "循环体第一件事就要看 alive 与序号（撤掉这句就必须红）",
  );
  // finally 也要比序号，否则旧请求结束会把 loading 提前置 false。
  const fin = builder.match(/\.finally\(\(\) => \{([\s\S]{0,300}?)\}\);/);
  assert.ok(fin, "要能找到 finally");
  assert.match(fin[1], /if \(!alive \|\| mine !== loadSeq\.current\) return;/, "finally 里要同时看 alive 与序号");
  assert.match(fin[1], /setLoading\(false\)/);
});
