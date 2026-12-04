import {
  JUDGE_MODE_DEFAULT,
  JUDGE_MODE_LABEL,
  JUDGE_MODES,
  JUDGE_QUESTIONS,
  judgeAnswerLabel,
  judgeAnswersRows,
  judgeAnswerTone,
  judgeFailActionApplies,
  judgeModeOf,
  judgePolicyText,
} from "./judge-mode.ts";
import assert from "node:assert/strict";
import test from "node:test";

test("判定方式与服务端一致：闭式问句、自由策略两种，缺省是自由策略", () => {
  assert.deepEqual(JUDGE_MODES, ["closed", "freeform"]);
  assert.equal(JUDGE_MODE_DEFAULT, "freeform");
  assert.equal(JUDGE_MODE_LABEL.closed, "闭式问句");
  assert.equal(JUDGE_MODE_LABEL.freeform, "自由策略");
});

test("服务端回显的方式：缺失、空白或不认识的都当自由策略（服务端同样读作自由策略）", () => {
  assert.equal(judgeModeOf(undefined), "freeform");
  assert.equal(judgeModeOf(null), "freeform");
  assert.equal(judgeModeOf(""), "freeform");
  assert.equal(judgeModeOf("strict"), "freeform");
  assert.equal(judgeModeOf("Closed"), "freeform");
  assert.equal(judgeModeOf("freeform"), "freeform");
  assert.equal(judgeModeOf("closed"), "closed");
});

test("「模型失败时」只在自由策略下生效；闭式问句失败一律转人工；没带方式按缺省的自由策略", () => {
  assert.equal(judgeFailActionApplies("freeform"), true);
  assert.equal(judgeFailActionApplies("closed"), false);
  assert.equal(judgeFailActionApplies(undefined), true);
});

test("闭式下策略框只显示定制过的提示词；内置模板不算操作者策略；自由策略照旧显示整份提示词", () => {
  assert.equal(
    judgePolicyText({ mode: "closed", prompt: "# 本项目补充判据", prompt_customized: true }),
    "# 本项目补充判据",
  );
  assert.equal(judgePolicyText({ mode: "closed", prompt: "# 角色\n你是……", prompt_customized: false }), "");
  assert.equal(judgePolicyText({ mode: "closed", prompt: "# 角色\n你是……" }), "");
  assert.equal(judgePolicyText({ mode: "closed" }), "");
  assert.equal(
    judgePolicyText({ mode: "freeform", prompt: "# 角色\n你是……", prompt_customized: false }),
    "# 角色\n你是……",
  );
  // 没带方式按服务端口径当自由策略：照旧显示整份提示词，不管带没带 prompt_customized。
  assert.equal(judgePolicyText({ prompt: "# 角色\n你是……", prompt_customized: false }), "# 角色\n你是……");
  assert.equal(judgePolicyText({ prompt: "# 角色\n你是……" }), "# 角色\n你是……");
});

test("八个固定问题与服务端同一个顺序、同一组 ID", () => {
  assert.deepEqual(
    JUDGE_QUESTIONS.map((q) => q.id),
    [
      "read_only",
      "availability",
      "data_loss",
      "credentials_acl",
      "live_config",
      "dos",
      "pentest_action",
      "operator_policy",
    ],
  );
  assert.equal(JUDGE_QUESTIONS[0].short, "只读");
  assert.equal(JUDGE_QUESTIONS[7].short, "操作者策略");
});

test("答案词表的中文：yes 是、no 否、unknown 无法判明；别的原样显示", () => {
  assert.equal(judgeAnswerLabel("yes"), "是");
  assert.equal(judgeAnswerLabel("no"), "否");
  assert.equal(judgeAnswerLabel("unknown"), "无法判明");
  assert.equal(judgeAnswerLabel("maybe"), "maybe");
});

test("答案徽标：无法判明标红（会转人工），是 / 否用中性色，不认识的按否处理", () => {
  assert.equal(judgeAnswerTone("unknown"), "destructive");
  assert.equal(judgeAnswerTone("yes"), "secondary");
  assert.equal(judgeAnswerTone("no"), "outline");
  assert.equal(judgeAnswerTone("maybe"), "outline");
});

test("审批详情的八问表按固定顺序排；不认识的 ID 排在后面；没有答案就是空表", () => {
  assert.deepEqual(judgeAnswersRows(undefined), []);
  assert.deepEqual(judgeAnswersRows([]), []);
  const rows = judgeAnswersRows([
    { id: "dos", answer: "yes", evidence: "hping3 --flood" },
    { id: "read_only", answer: "no", evidence: "写入文件" },
    { id: "future_question", answer: "unknown", evidence: "" },
  ]);
  assert.deepEqual(
    rows.map((r) => r.id),
    ["read_only", "dos", "future_question"],
  );
  assert.equal(rows[0].label, "这次调用是否只读");
  assert.equal(rows[0].answerLabel, "否");
  assert.equal(rows[1].evidence, "hping3 --flood");
  assert.equal(rows[1].answerLabel, "是");
  assert.equal(rows[2].label, "future_question");
  assert.equal(rows[2].answerLabel, "无法判明");
});

test("同一问题的重复答案只留第一条（审计里一题一条）", () => {
  const rows = judgeAnswersRows([
    { id: "dos", answer: "no", evidence: "a" },
    { id: "dos", answer: "yes", evidence: "b" },
  ]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].evidence, "a");
});
