import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import test from "node:test";

// 与重放器的测试同一种加载方式：Node 20 也能跑。
const require = createRequire(import.meta.url);
require("ts-node").register({
  transpileOnly: true,
  compilerOptions: { module: "CommonJS", moduleResolution: "Node10" },
});
const {
  BOX_META,
  BOX_ORDER,
  countGates,
  evolutionEffect,
  GATE_VERDICT_LABEL,
  gateToggleValue,
  gateSource,
  gateVerdict,
  isEngagementMode,
  isTaskEngagement,
  modeStageShort,
  stageHint,
  stageStatus,
} = require("./engagement-meta.ts");

test("盒型轨道固定四个、顺序黑 → 灰 → 白+黑 → 白，每个都有文案", () => {
  assert.deepEqual([...BOX_ORDER], ["black", "grey", "hybrid", "white"]);
  for (const box of BOX_ORDER) {
    assert.ok(BOX_META[box].label, `${box} 缺 label`);
    assert.ok(BOX_META[box].tone, `${box} 缺 tone`);
  }
});

test("stageStatus：done 优先，其次是当前阶段，当前之前没走完的是已越过，之后是待开始", () => {
  const done = { done: true, passed: 2, blocking: 2 };
  const notDone = { done: false, passed: 1, blocking: 2 };
  // 三个阶段：第一个走完、第二个是当前、第三个没到。
  assert.equal(stageStatus(done, 1, 0), "done");
  assert.equal(stageStatus(notDone, 1, 1), "active");
  assert.equal(stageStatus(notDone, 1, 2), "pending");
  // 人工把当前阶段直接拨到第三个（采纳了往后跳的演进）：第二个没走完、却已被越过。
  assert.equal(stageStatus(notDone, 2, 1), "skipped");
  assert.equal(stageStatus(done, 2, 0), "done");
  // 当前在第一个阶段时，后面没走完的阶段是还没走到，不是已越过。
  assert.equal(stageStatus(notDone, 0, 1), "pending");
});

test("countGates：只数阻塞闸门，审批类不计；一个闸门都没有时是 0 而不是 NaN", () => {
  const progress = {
    stages: [
      { passed: 2, blocking: 2 },
      { passed: 1, blocking: 3 },
    ],
  };
  assert.deepEqual(countGates(progress), { passed: 3, total: 5, percent: 60 });
  assert.deepEqual(countGates({ stages: [] }), { passed: 0, total: 0, percent: 0 });
  // 5/6 四舍五入到 83。
  assert.equal(countGates({ stages: [{ passed: 5, blocking: 6 }] }).percent, 83);
});

test("gateSource：有数据条件的自动判定，可人工的写出来，两样都占的都写", () => {
  assert.equal(gateSource({ when: "assets > 0" }), "自动判定");
  assert.equal(gateSource({ manual: true }), "人工确认");
  assert.equal(gateSource({ when: "findings > 0", manual: true }), "自动判定 · 可人工确认");
  assert.equal(gateSource({}), "只读");
});

test("gateVerdict：人工记录优先于数据，人工有确认与取消两样", () => {
  assert.equal(gateVerdict({ passed: false, by: "" }), "waiting");
  assert.equal(gateVerdict({ passed: true, by: "signal" }), "signal");
  assert.equal(gateVerdict({ passed: true, by: "manual" }), "manual");
  // 数据满足了但被人明确取消：by 是 manual、passed 是 false。
  assert.equal(gateVerdict({ passed: false, by: "manual" }), "vetoed");
  assert.equal(GATE_VERDICT_LABEL.vetoed, "人工取消");
});

test("gateToggleValue：勾上发 true；取消勾选时人工记录撤回（null），按数据过的才是明确取消（false）", () => {
  assert.equal(gateToggleValue({ passed: false, by: "" }, true), true);
  // 撤回人工确认 / 人工取消：回到按数据判定。
  assert.equal(gateToggleValue({ passed: true, by: "manual" }, false), null);
  assert.equal(gateToggleValue({ passed: false, by: "manual" }, false), null);
  // 数据已过，人工取消：发 false，不是撤回。
  assert.equal(gateToggleValue({ passed: true, by: "signal" }, false), false);
});

test("stageHint：全过、闸门齐了、只剩等数据、有人工可确认，四种说法", () => {
  const gate = (label, extra = {}) => ({ label, kind: "evidence", manual: false, passed: false, by: "", ...extra });
  assert.equal(stageHint({ all_done: true, current_index: 0, stages: [] }), "闸门已全部通过，可以进入报告收尾。");
  // 当前阶段只剩审批类没过：审批不阻塞，照样算齐。
  assert.match(
    stageHint({
      all_done: false,
      current_index: 0,
      stages: [{ name: "验证", gates: [gate("主管审批", { kind: "approval" })] }],
    }),
    /「验证」的阻塞闸门已齐/,
  );
  assert.match(
    stageHint({
      all_done: false,
      current_index: 0,
      stages: [{ name: "打点", gates: [gate("有资产"), gate("有事实")] }],
    }),
    /还有 2 个闸门等任务数据满足：有资产、有事实。/,
  );
  assert.match(
    stageHint({
      all_done: false,
      current_index: 0,
      stages: [{ name: "打点", gates: [gate("有资产"), gate("范围已确认", { manual: true })] }],
    }),
    /还有 2 个闸门未通过，其中 1 个可以人工确认：范围已确认。/,
  );
  assert.equal(stageHint({ all_done: false, current_index: 3, stages: [] }), "");
});

test("evolutionEffect：逐项写明会发生什么，换模式只记建议，什么都没有时也有一句", () => {
  const mode = {
    stages: [
      { id: "recon", name: "打点" },
      { id: "source", name: "源码定位" },
    ],
  };
  const nameOf = (key) => `模式${key}`;
  assert.equal(
    evolutionEffect(
      { to_stage: "source", to_box: "hybrid", to_mode: "code-audit", rationale: "拿到源码。" },
      mode,
      nameOf,
    ),
    "当前阶段改为「源码定位」；盒型记为「白加黑」；记下「建议转入 模式code-audit」（本任务的模式不变，要换模式请另起任务）。拿到源码。",
  );
  assert.equal(evolutionEffect({ rationale: "理由。" }, mode, nameOf), "只记一条演进记录。理由。");
});

test("modeStageShort：按阶段 id 查短名；没绑模式或查不到时返回 undefined", () => {
  const mode = {
    stages: [
      { id: "recon", short: "打点" },
      { id: "triage", short: "分诊" },
    ],
  };
  assert.equal(modeStageShort(mode, "triage"), "分诊");
  assert.equal(modeStageShort(mode, "nope"), undefined);
  assert.equal(modeStageShort(mode, undefined), undefined);
  assert.equal(modeStageShort(undefined, "recon"), undefined);
});

test("isEngagementMode：空值、缺字段的不算；演示模式带的那份模式快照 7 个都能过", () => {
  assert.equal(isEngagementMode(null), false);
  assert.equal(isEngagementMode({}), false);
  assert.equal(isEngagementMode([]), false);
  // 阶段里缺 gates 数组：界面会直接读它。
  assert.equal(
    isEngagementMode({
      key: "x",
      name: "x",
      stages: [{ id: "a", actions: [], deliverables: [] }],
      evolutions: [],
      constraints: [],
      fit: [],
      deliverables: [],
    }),
    false,
  );
  const snapshot = require("./mock/engagement-modes-snapshot.json");
  assert.equal(snapshot.modes.length, 7);
  for (const mode of snapshot.modes) assert.ok(isEngagementMode(mode), `${mode.key} 没通过校验`);
});

test("isTaskEngagement：要 mode、progress 的阶段下标与阶段列表、演进列表、人工记录；缺一样都不算", () => {
  assert.equal(isTaskEngagement(undefined), false);
  assert.equal(isTaskEngagement({}), false);
  const good = {
    mode: "src",
    progress: { current_stage: "a", current_index: 0, stages: [{ id: "a", gates: [] }] },
    evolutions: [],
    manual_gates: {},
  };
  assert.ok(isTaskEngagement(good));
  assert.equal(isTaskEngagement({ ...good, progress: { ...good.progress, stages: [{ id: "a" }] } }), false);
  assert.equal(isTaskEngagement({ ...good, manual_gates: undefined }), false);
  assert.equal(isTaskEngagement({ ...good, progress: { ...good.progress, current_index: undefined } }), false);
});

// 写接口（人工确认闸门、采纳演进）拿到结果时要作废还在路上的轮询（整分支终审 M7）：轮询读的是写之前的
// 状态，晚一步回来会把刚做的人工确认盖回去。这里直接核对组件源码的接线。
test("作战页签：写接口拿到结果后作废在途的轮询", () => {
  const source = readFileSync(
    new URL("../app/(main)/function/tasks/detail/_tabs/engagement-tab.tsx", import.meta.url),
    "utf8",
  );
  const apply = /function applyState\(result: unknown\) \{([\s\S]*?)\n {2}\}/.exec(source);
  assert.ok(apply, "应有 applyState");
  assert.match(apply[1], /\+\+loadSeq\.current/);
});
