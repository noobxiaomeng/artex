import assert from "node:assert/strict";
import { createRequire } from "node:module";
import test from "node:test";

// 演示模式的静态数据与后端契约不一致的四处（审计 web-lib-mock-1-k1 / -1-k2 / -1-k3 /
// web-lib-mock-2-k3）。全部跑真实的 mockHandle，不复制判定逻辑。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const data = require("./data.ts");
const { mockHandle } = require("./handler.ts");

const SEVERITIES = ["critical", "high", "medium", "low"];

test("演示模式：活动流按 seq 升序返回，增量分页不跳号", async () => {
  const first = await mockHandle("GET", "/exploration/activity?limit=30");
  const seqs = first.items.map((item) => item.seq);
  assert.ok(seqs.length > 0, "第一页不能为空");
  for (let i = 1; i < seqs.length; i++) {
    assert.ok(seqs[i] > seqs[i - 1], `第 ${i} 项 seq=${seqs[i]} 应大于前一项 seq=${seqs[i - 1]}（按 seq 升序）`);
  }
  assert.equal(first.cursor, seqs[seqs.length - 1], "cursor 必须是本页末项的 seq");

  // 按 cursor 一直翻到底，应恰好覆盖全部活动、无重复无遗漏。
  const seen = [...seqs];
  let cursor = first.cursor;
  for (let guard = 0; guard < 100; guard++) {
    const page = await mockHandle("GET", `/exploration/activity?limit=30&since=${cursor}`);
    if (page.items.length === 0) break;
    for (const item of page.items) seen.push(item.seq);
    cursor = page.cursor;
  }
  const all = data.activity.map((item) => item.seq).sort((a, b) => a - b);
  assert.deepEqual(
    [...seen].sort((a, b) => a - b),
    all,
    "翻页累计的活动 seq 必须与数据集完全一致（不漏号、不重复）",
  );
});

test("演示模式：任务列表的漏洞计数与发现数据一致", async () => {
  const res = await mockHandle("GET", "/tasks");
  assert.ok(Array.isArray(res.tasks) && res.tasks.length > 0, "任务列表不能为空");
  const expected = new Map();
  for (const finding of data.findings) {
    if (!finding.task_id) continue;
    const counts = expected.get(finding.task_id) ?? { critical: 0, high: 0, medium: 0, low: 0 };
    counts[finding.severity]++;
    expected.set(finding.task_id, counts);
  }
  for (const task of res.tasks) {
    const want = expected.get(task.id) ?? { critical: 0, high: 0, medium: 0, low: 0 };
    assert.ok(task.findings, `任务 ${task.id} 必须带 findings 计数（后端任务列表接口总是算这一项）`);
    for (const severity of SEVERITIES) {
      assert.equal(
        task.findings[severity],
        want[severity],
        `任务 ${task.id} 的 ${severity} 计数应为 ${want[severity]}，实际 ${task.findings[severity]}`,
      );
    }
  }
  // t-shop-pay 在 findings[] 里有 1 条 medium，任务列表不能显示 0。
  const shop = res.tasks.find((task) => task.id === "t-shop-pay");
  assert.ok(shop, "演示数据里应有 t-shop-pay 任务");
  assert.equal(shop.findings.medium, 1, "t-shop-pay 的 medium 计数应为 1");
});

test("演示模式：任务详情接口不带 findings 计数（对齐后端 getTask）", async () => {
  // 后端只有 listTasks 给 Findings 指针（server/dto.go:69 的 omitempty），getTask 不带；
  // 演示数据的字面量会随 findings[] 增删漂移，详情接口也不能把它漏出去。
  for (const id of ["t-acme-web", "t-acme-api", "t-shop-pay"]) {
    const task = await mockHandle("GET", `/tasks/${id}`);
    assert.equal(task.id, id);
    assert.equal("findings" in task, false, `任务详情 ${id} 不该带 findings 字段（后端 getTask 不设它）`);
  }
});

test("演示模式：token 会话聚合覆盖 plan 与 main:0", async () => {
  const res = await mockHandle("GET", "/exploration/tokens");
  const bySession = new Map(res.sessions.map((item) => [item.session, item]));
  assert.ok(bySession.has("plan"), "规划者会话必须出现在 token 聚合里（键为 plan）");
  assert.ok(
    res.sessions.some((item) => item.session === "main:0"),
    "主 Agent 会话必须按后端的 'main:'||main_seg 键出现在聚合里（main:0）",
  );
  assert.ok(!bySession.has("main"), "不应再出现裸 'main' 键（前端用 main:<seg> 查表）");
  for (const key of ["plan", "main:0"]) {
    const item = bySession.get(key);
    const total = item.input_tokens + item.output_tokens + item.cache_read_tokens + item.cache_write_tokens;
    assert.ok(total > 0, `会话 ${key} 的 token 合计应大于 0，实际 ${total}`);
  }
});

test("演示模式：发现页的收录裁决与时间范围筛选生效", async () => {
  const eligible = await mockHandle("GET", "/exploration/findings?page=1&limit=200&intake=eligible");
  assert.ok(eligible.total > 0, "演示数据里应至少有一条 eligible 的发现");
  for (const item of eligible.items) {
    assert.equal(item.intake_status, "eligible", `intake=eligible 不该返回 intake_status=${item.intake_status} 的发现`);
  }

  const stats = await mockHandle("GET", "/exploration/findings/stats?intake=eligible");
  assert.equal(stats.total, eligible.total, "统计的 total 应与同一筛选下的列表条数一致");
  assert.equal(stats.intake_eligible, eligible.total, "intake_eligible 应等于筛选后的条数");
  assert.equal(stats.intake_rejected, 0, "筛选 eligible 时 intake_rejected 应为 0");

  const unfiltered = await mockHandle("GET", "/exploration/findings/stats");
  const sum =
    unfiltered.intake_eligible +
    unfiltered.intake_rejected +
    unfiltered.intake_needs_review +
    unfiltered.intake_unevaluated;
  assert.equal(sum, unfiltered.total, "四条收录裁决计数之和应等于总数");

  // 时间范围：from 之后只剩 2026-07-26 当天的发现。
  const from = "2026-07-26T00:00:00Z";
  const ranged = await mockHandle("GET", `/exploration/findings?page=1&limit=200&from=${encodeURIComponent(from)}`);
  const expected = data.findings.filter((finding) => Date.parse(finding.ts) >= Date.parse(from));
  assert.equal(ranged.total, expected.length, `from=${from} 之后应有 ${expected.length} 条发现`);
  for (const item of ranged.items) {
    assert.ok(Date.parse(item.ts) >= Date.parse(from), `from 筛选不该返回 ${item.ts} 的发现`);
  }

  const to = "2026-07-25T23:59:59Z";
  const upTo = await mockHandle("GET", `/exploration/findings?page=1&limit=200&to=${encodeURIComponent(to)}`);
  const expectedTo = data.findings.filter((finding) => Date.parse(finding.ts) <= Date.parse(to));
  assert.equal(upTo.total, expectedTo.length, `to=${to} 之前应有 ${expectedTo.length} 条发现`);
});
