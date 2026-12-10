import {
  canConfirmSwitch,
  effectiveProfile,
  PROFILE_CARDS,
  profileBadge,
  profileGateHint,
  profileLabel,
  profileSnapshotBroken,
  probeNeededForSwitch,
  stanceLabel,
  switchDialogModel,
  switchDoneMessage,
  switchRepairModel,
} from "./task-profile.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

test("三张卡覆盖三档且第一张是通用", () => {
  assert.deepEqual(
    PROFILE_CARDS.map((card) => card.key),
    ["general", "src", "redteam"],
  );
});

test("档位的名字不带「模式」：「模式」只留给作战模式", () => {
  // 2026-12-02 改的口径：建任务面板上「作战模式」才是模式，选档位的那一栏叫「档位」。
  assert.deepEqual(
    PROFILE_CARDS.map((card) => card.name),
    ["通用", "SRC", "红队（内网）"],
  );
  for (const card of PROFILE_CARDS) {
    assert.doesNotMatch(card.name, /模式/);
  }
});

test("通用档与 SRC 档都带 SRC 挖掘打法库：卡片要与后端的禁用表一致", () => {
  // 2026-12-10 老大定：通用档的能力边界全部放开，clown-src 回到通用档可见（taskprofile/general.yaml 的 disabled_skills
  // 清空；2026-12-04 曾只在 SRC 档可见，红队档照旧禁）。这里读不到后端的 yaml，只能在卡片文案上钉：
  // 谁改了禁用表却没改卡片，这条提醒他同步。
  const card = (key) => PROFILE_CARDS.find((c) => c.key === key);
  assert.ok(card("general").lines.includes("带 SRC 挖掘打法库（clown-src）"));
  assert.ok(card("src").lines.includes("带 SRC 挖掘打法库（clown-src）"));
});

test("只有 SRC 的卡片写明「只取证、不深入」，通用与红队没有这一条", () => {
  const card = (key) => PROFILE_CARDS.find((c) => c.key === key);
  const mentions = (key) => card(key).lines.some((line) => line.includes("只取证、不深入"));
  // 通用档 2026-12-10 起不再启用只取证规则类（taskprofile/general.yaml 的 rules.evidence_only: false）；
  // SRC 档照旧启用。卡片要与后端一致。
  assert.equal(mentions("general"), false);
  assert.equal(mentions("src"), true);
  assert.equal(mentions("redteam"), false);
});

test("通用档卡片写明能力边界已放开：利用类 PoC 可见、审批自动放行", () => {
  // 对应 taskprofile/general.yaml 的 poc.visible_categories（含 exploit）与 approval（1 秒 / allow）。
  const card = (key) => PROFILE_CARDS.find((c) => c.key === key);
  assert.ok(card("general").lines.includes("利用类 PoC 可见"));
  // 写 PoC 库的那条审批（防借对话往共享库投毒）不吃档位的 1 秒放行，卡片要写明这个例外。
  assert.ok(card("general").lines.includes("任务里的审批 1 秒自动放行（写 PoC 库除外）"));
  for (const key of ["src", "redteam"]) {
    assert.equal(card(key).lines.includes("利用类 PoC 可见"), false, `${key} 档不该照抄通用档的这一条`);
  }
});

test("空档位显示通用档的名字，未知档位原样返回", () => {
  assert.equal(profileLabel(""), "通用");
  assert.equal(profileLabel("unknown-x"), "unknown-x");
  // 三档的显示名与后端目录（taskprofile/*.yaml 的 name）逐字一致：换档弹窗直接用 profileLabel，
  // 后端写的换档告知用的是 yaml 里的 name，两边必须一字不差。
  assert.equal(profileLabel("general"), "通用");
  assert.equal(profileLabel("src"), "SRC");
  assert.equal(profileLabel("redteam"), "红队（内网）");
});

test("建任务面板把选档位的那一栏叫「档位」，「模式」只出现在作战模式上", () => {
  // 面板文案没有组件级测试，只能在源码上钉：标签是「档位」而不是「任务模式」，提示里不再把档位叫成「SRC 模式」。
  const page = readFileSync(new URL("../app/(main)/function/tasks/page.tsx", import.meta.url), "utf8");
  assert.match(page, /<Label>\{translate\("taskUI\.tier"\)\}<\/Label>/);
  assert.doesNotMatch(page, /<Label>任务模式<\/Label>/);
  assert.doesNotMatch(page, /SRC 模式/);
  // 作战模式那一段的说明指向下面那一栏，用词要跟标签一致。
  const picker = readFileSync(new URL("../components/engagement/engagement-mode-picker.tsx", import.meta.url), "utf8");
  const dictionary = readFileSync(new URL("../i18n/supplement-ui-messages.ts", import.meta.url), "utf8");
  assert.match(picker, /<UIText message="supplement\.engagementModeDescription" \/>/);
  assert.match(dictionary, /下面的「档位」管能做什么/);
  assert.doesNotMatch(picker, /任务模式/);
});

test("徽标只给 src 与 redteam 出字", () => {
  assert.equal(profileBadge("general").text, "");
  assert.equal(profileBadge("src").text, "SRC");
  assert.equal(profileBadge("redteam").tone, "redteam");
  assert.equal(profileBadge("redteam").text, "红队");
});

test("老任务按 mode 回退档位", () => {
  assert.equal(effectiveProfile({ profile: "", mode: "src" }), "src");
  assert.equal(effectiveProfile({ profile: "", mode: "standard" }), "general");
  assert.equal(effectiveProfile({ profile: "redteam" }), "redteam");
});

test("口径文案", () => {
  assert.equal(stanceLabel("standard"), "标准");
  assert.equal(stanceLabel("no_refusal"), "不拒答");
});

test("换档弹窗写清会变、生效时点、留痕", () => {
  const model = switchDialogModel({ profile: "general", version: "2026-11-25.1" }, { key: "src", name: "SRC" });
  assert.match(model.title, /从「通用」换成「SRC」/);
  assert.ok(model.changes.length > 0);
  assert.ok(model.timing.includes("下一次运行"));
  assert.ok(model.audit.includes("审计"));
});

test("换档确认必须先勾选", () => {
  assert.equal(canConfirmSwitch(false), false);
  assert.equal(canConfirmSwitch(true), true);
});

test("挂了档位却拿不到定义版本 = 快照读不出；老任务不算", () => {
  assert.equal(profileSnapshotBroken({ profile: "src", profile_version: "" }), true);
  assert.equal(profileSnapshotBroken({ profile: "src", profile_version: "2026-11-25.1" }), false);
  assert.equal(profileSnapshotBroken({ profile: "", profile_version: "" }), false);
});

test("同档同口径不发预览，除非快照读不出", () => {
  const current = { profile: "src", stance: "standard" };
  const same = { profile: "src", stance: "standard" };
  assert.equal(probeNeededForSwitch(current, same, false), false);
  assert.equal(probeNeededForSwitch(current, same, true), true);
  assert.equal(probeNeededForSwitch(current, { profile: "redteam", stance: "standard" }, false), true);
  assert.equal(probeNeededForSwitch(current, { profile: "src", stance: "no_refusal" }, false), true);
  // 口径留空按标准算。
  assert.equal(probeNeededForSwitch(current, { profile: "src", stance: "" }, false), false);
});

test("修复快照的弹窗与确认文案不写成「已换档」", () => {
  const model = switchRepairModel({ key: "src", name: "SRC" });
  assert.match(model.title, /重建/);
  assert.match(model.changes[0], /快照读不出/);
  assert.match(model.timing, /重新启动/);
  assert.match(model.audit, /审计/);

  const repaired = {
    ok: true,
    changed: true,
    repaired: true,
    from: { profile: "src", version: "" },
    to: { profile: "src", version: "2026-11-25.1" },
    effects: { immediate: [], next_run: [] },
  };
  const switched = {
    ok: true,
    changed: true,
    from: { profile: "general", version: "2026-11-25.1" },
    to: { profile: "src", version: "2026-11-25.1" },
    effects: { immediate: ["拦截规则动作"], next_run: [] },
  };
  assert.match(switchDoneMessage(repaired), /快照已重建/);
  assert.doesNotMatch(switchDoneMessage(repaired), /已换档/);
  assert.match(switchDoneMessage(switched), /已换档/);
});

test("档位条下的提示按原因给出下一步", () => {
  const ok = { profile: "redteam", profile_version: "2026-11-25.1" };
  // 因档位被拦下：红队档多半是还没登记范围；不再一律说成「快照读不到」。
  const parked = { ...ok, paused: true, pause_reason: "paused_by_profile_gate" };
  const parkedHint = profileGateHint(parked);
  assert.match(parkedHint, /登记测试范围/);
  assert.doesNotMatch(parkedHint, /快照读不到/);
  // 快照读不出：说明怎么重建；已被拦下的再补一句「点继续」。
  const broken = { profile: "src", profile_version: "", paused: false, pause_reason: "" };
  assert.match(profileGateHint(broken), /重建快照/);
  assert.doesNotMatch(profileGateHint(broken), /继续/);
  assert.match(profileGateHint({ ...broken, paused: true, pause_reason: "paused_by_profile_gate" }), /重建快照.*继续/);
  // 正常任务、因别的原因暂停的任务：没有提示。
  assert.equal(profileGateHint({ ...ok, paused: false, pause_reason: "" }), null);
  assert.equal(profileGateHint({ ...ok, paused: true, pause_reason: "paused_by_user" }), null);
  // 老任务（没挂档位）没有定义版本是正常的。
  assert.equal(profileGateHint({ profile: "", profile_version: "", paused: false, pause_reason: "" }), null);
});

test("发现度量页按 task_mode 切片的那张图不叫「任务模式」，写明是档位之前的旧字段", () => {
  // task_mode（standard / src）是档位出现之前的旧字段；叫「任务模式」会让人以为是作战模式或档位。
  const page = readFileSync(new URL("../app/(main)/function/metrics/page.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(page, /按任务模式/);
  assert.match(page, /title=\{ui\("metrics\.byTaskMode"\)\}/);
  const messages = readFileSync(new URL("../i18n/metrics-messages.ts", import.meta.url), "utf8");
  assert.match(messages, /"metrics\.byTaskMode": \["按任务 mode（standard \/ src；档位出现之前的旧字段）"/);
  assert.doesNotMatch(page, /暂无模式维度数据/);
});
