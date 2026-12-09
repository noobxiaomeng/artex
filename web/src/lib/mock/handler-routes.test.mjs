import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 演示模式（NEXT_PUBLIC_MOCK=1）的路由表必须覆盖真后端已有的写接口。漏一条的后果不是报错，
// 而是被后面的「单条 finding 兜底」或「读兜底」静默吞掉：总览页拿到 [] 后对 undefined 调 .trim()
// 崩掉整页，批量处置的 toast 显示「undefined 条」，删除按钮点了什么也没删。
// 这里跑真实的 mockHandle，按真后端的返回形状钉住。

const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const { mockHandle } = require("./handler.ts");

test("演示模式：GET/PUT /tasks/{id}/src-rules 返回字符串，不落进读兜底的 []", async () => {
  const { tasks } = await mockHandle("GET", "/tasks");
  const taskId = tasks[0].id;
  const got = await mockHandle("GET", `/tasks/${taskId}/src-rules`);
  assert.ok(got && !Array.isArray(got), "src-rules 必须是对象，不是读兜底的空数组");
  assert.equal(typeof got.src_rules, "string", "src_rules 必须是字符串（总览页会直接对它调 .trim()）");

  const text = "# 只收 xss\n- 影响证明要能复现";
  const saved = await mockHandle("PUT", `/tasks/${taskId}/src-rules`, JSON.stringify({ src_rules: text }));
  assert.equal(saved.ok, true);
  const again = await mockHandle("GET", `/tasks/${taskId}/src-rules`);
  assert.equal(again.src_rules, text, "PUT 之后 GET 要读回同一份规则");
});

test("演示模式：DELETE /exploration/findings/{id} 真的删掉这一条，不被单条 finding 兜底吞掉", async () => {
  const before = await mockHandle("GET", "/exploration/findings");
  const victim = before[0];
  assert.ok(victim?.id, "演示数据里至少有一条漏洞");

  const res = await mockHandle("DELETE", `/exploration/findings/${victim.id}`);
  assert.equal(res.deleted, true);
  assert.equal(String(res.id), String(victim.id));

  const after = await mockHandle("GET", "/exploration/findings");
  assert.equal(
    after.some((item) => item.id === victim.id),
    false,
    "删除后列表里不该还有这一条",
  );
});

test("演示模式：batch-status / batch-intake 命中批量接口，返回真实的 updated 条数", async () => {
  const list = await mockHandle("GET", "/exploration/findings");
  const ids = list.slice(0, 3).map((item) => item.id);
  assert.equal(ids.length, 3);

  const status = await mockHandle(
    "POST",
    "/exploration/findings/batch-status",
    JSON.stringify({ ids, status: "confirmed" }),
  );
  assert.equal(status.updated, 3, "updated 必须是数字且等于命中的条数，否则界面显示「undefined 条」");
  assert.equal(status.status, "confirmed");

  const intake = await mockHandle(
    "POST",
    "/exploration/findings/batch-intake",
    JSON.stringify({ ids, intake_status: "eligible", intake_reason: "复核通过" }),
  );
  assert.equal(intake.updated, 3);
  assert.equal(intake.intake_status, "eligible");

  const after = await mockHandle("GET", "/exploration/findings");
  for (const id of ids) {
    const row = after.find((item) => item.id === id);
    assert.equal(row.status, "confirmed");
    assert.equal(row.intake_status, "eligible");
  }
});

test("演示模式：批量接口沿用后端的参数校验（ids 数量、非法状态）", async () => {
  await assert.rejects(
    () => mockHandle("POST", "/exploration/findings/batch-status", JSON.stringify({ ids: [], status: "confirmed" })),
    /1-500/,
  );
  await assert.rejects(
    () =>
      mockHandle(
        "POST",
        "/exploration/findings/batch-status",
        JSON.stringify({ ids: ["f-1"], status: "not-a-status" }),
      ),
    /status/,
  );
});

// 兜底归一：即便接口形状不对（老 mock、代理出错回 []），总览页也不能把 undefined 塞进
// srcRulesText——它在 textarea 的 onChange 之外还会被 .trim()，一旦是 undefined 整页崩。
test("演示模式：总览页把 src_rules 归一成字符串再落 state", () => {
  const tab = readFileSync(
    new URL("../../app/(main)/function/tasks/detail/_tabs/overview-tab.tsx", import.meta.url),
    "utf8",
  );
  assert.match(tab, /setSrcRulesText\(typeof resp\?\.src_rules === "string" \? resp\.src_rules : ""\)/);
  assert.doesNotMatch(tab, /setSrcRulesText\(resp\.src_rules\)/);
});
