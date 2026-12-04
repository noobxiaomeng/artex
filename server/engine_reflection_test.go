package server

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func reflectionAfterRun(t *testing.T, task *Task, intentID int64) db.IntentReflection {
	t.Helper()
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("读意图 %d：node=%v err=%v", intentID, node, err)
	}
	r, ok := db.ReflectionOf(node)
	if !ok {
		t.Fatalf("意图 %#v 到终态后应带着反思，payload=%s", node.State, node.Payload)
	}
	return r
}

// 意图正常跑完但什么都没写回：收尾时由引擎写下反思（不调模型）——终态、原因、
// 维度、零写回的教训、这条意图的工具调用数。写进的是意图节点自己的 payload。
func TestRunIntentRecordsReflectionWhenDone(t *testing.T) {
	m, task, _ := newIdleTask(t, "reflection done")
	turnOffIdleSettle(t, m)
	intentID, _, runs := budgetProbeRun(t, NewEngine(m), task, 2)
	r := reflectionAfterRun(t, task, intentID)
	if r.State != "done" || r.Reason != "completed" || r.Dimension != "other" {
		t.Fatalf("应是 done / completed / 推不出维度（other）：%+v", r)
	}
	if !strings.Contains(r.Lesson, "跑完但什么都没留下") || !strings.Contains(r.Lesson, "是否真的验证过存疑") {
		t.Fatalf("零写回的教训应点明存疑：%s", r.Lesson)
	}
	if !strings.Contains(r.Lesson, "原方向：fixture。") {
		t.Fatalf("教训应带上原方向：%s", r.Lesson)
	}
	if r.ToolCalls != int(runs.Load()) || r.ToolErrors != 0 || r.Wrote.Total() != 0 || r.Yield != 0 {
		t.Fatalf("计数应来自数据（探针真跑 %d 次）：%+v", runs.Load(), r)
	}
	if !strings.Contains(r.Lesson, fmt.Sprintf("工具 %d 次、出错 0 次", runs.Load())) {
		t.Fatalf("教训里应带上这条意图自己的工具计数：%s", r.Lesson)
	}
	if r.RecordedAt.IsZero() {
		t.Fatal("应记下写入时间")
	}
}

// 上一条意图到终态时留下的教训，会进下一条同方向意图的系统提示（在末尾）；不相干的意图不带。
// 走真实 runIntent + 真实 worker：钉住的是执行者开工前真的看到了它。
func TestRunIntentFeedsPriorLessonsToNextWorker(t *testing.T) {
	m, task, _ := newIdleTask(t, "reflection lessons")
	turnOffIdleSettle(t, m)
	first, _, _ := budgetProbeRunSummary(t, NewEngine(m), task, 1, "测上传绕过")
	if r := reflectionAfterRun(t, task, first); r.Dimension != "upload" {
		t.Fatalf("维度应按意图摘要推断（上传）：%+v", r)
	}

	_, same, _ := budgetProbeRunSummary(t, NewEngine(m), task, 0, "找上传接口测绕过")
	if len(same.systems) == 0 {
		t.Fatal("假模型应记下系统提示")
	}
	if !strings.Contains(same.systems[0], "【同方向历史经验") || !strings.Contains(same.systems[0], fmt.Sprintf("#%d ", first)) || !strings.Contains(same.systems[0], "原方向：测上传绕过。") {
		t.Fatalf("同方向的下一条意图应在系统提示里看到上一条的教训：…%s", same.systems[0][max(0, len(same.systems[0])-400):])
	}
	if _, unrelated, _ := budgetProbeRunSummary(t, NewEngine(m), task, 0, "看一下这个站的整体情况"); strings.Contains(unrelated.systems[0], "同方向历史经验") {
		t.Fatalf("不相干的意图不该带教训：…%s", unrelated.systems[0][max(0, len(unrelated.systems[0])-400):])
	}
}

// 预算把意图掐断：反思记 exhausted / budget，教训说明手段用到上限、不要原样重试。
func TestRunIntentRecordsReflectionWhenBudgetSpent(t *testing.T) {
	m, task, _ := newIdleTask(t, "reflection budget")
	turnOffIdleSettle(t, m)
	setBudget(t, m, 0, 0, 0, 3)
	intentID, _, _ := budgetProbeRun(t, NewEngine(m), task, 3)
	r := reflectionAfterRun(t, task, intentID)
	if r.State != "exhausted" || r.Reason != "budget" {
		t.Fatalf("应是 exhausted / budget：%+v", r)
	}
	for _, want := range []string{"用到上限仍无产出", "预算用尽", "不要原样重试"} {
		if !strings.Contains(r.Lesson, want) {
			t.Errorf("教训应包含 %q：%s", want, r.Lesson)
		}
	}
	if strings.Contains(r.Lesson, "外部故障") {
		t.Errorf("预算用尽不是外部故障，别写成可以原样接续：%s", r.Lesson)
	}
}

// 模型一直失败：意图落 blocked，反思记 model_error，教训说明是外部故障、方向本身没有结论（不是「打法无效」）。
// 走真实 runIntent：按既定策略先重试两次（各退避 3 秒）再落 blocked。
func TestRunIntentRecordsReflectionWhenModelFails(t *testing.T) {
	m, task, _ := newIdleTask(t, "reflection model error")
	turnOffIdleSettle(t, m)
	intentID, provider, _ := budgetProbeRunWith(t, NewEngine(m), task, 0, "验证水平越权", errors.New("模型挂了"))
	node, err := task.Store.GetNode(intentID)
	if err != nil || node.State != "blocked" {
		t.Fatalf("模型一直失败的意图应落 blocked：node=%+v err=%v", node, err)
	}
	if len(provider.requests) != 3 {
		t.Fatalf("应是初次加 2 次重试、共 3 次请求，实际 %d", len(provider.requests))
	}
	r := reflectionAfterRun(t, task, intentID)
	if r.State != "blocked" || r.Reason != "model_error" || r.Dimension != "authz" {
		t.Fatalf("应是 blocked / model_error / 越权：%+v", r)
	}
	for _, want := range []string{"被外部故障中断", "模型调用失败", "方向本身没有结论", "原方向：验证水平越权。"} {
		if !strings.Contains(r.Lesson, want) {
			t.Errorf("教训应包含 %q：%s", want, r.Lesson)
		}
	}
	if strings.Contains(r.Lesson, "不要原样重试") {
		t.Errorf("模型故障不是打法无效，别写成不要重试：%s", r.Lesson)
	}
	if r.ToolCalls != 0 || r.ToolErrors != 0 || r.Yield != 0 {
		t.Fatalf("没调过工具、没有产出：%+v", r)
	}
}

// 教训文案的分流是纯函数：按终态、有没有产出、为什么停各给一句话。
func TestSettleReflectionReason(t *testing.T) {
	cases := []struct {
		name string
		in   settleOutcome
		want string
	}{
		{name: "正常收尾", in: settleOutcome{State: "done", Reason: "completed"}, want: "completed"},
		{name: "止损钩子收手也算 done，原因照记", in: settleOutcome{State: "done", Reason: "stop_hook_prevented"}, want: "stop_hook_prevented"},
		{name: "步数上限", in: settleOutcome{State: "exhausted", Reason: "max_turns"}, want: "max_turns"},
		{name: "超时", in: settleOutcome{State: "exhausted", Reason: "timeout"}, want: "timeout"},
		{name: "预算用尽优先于空的收尾原因", in: settleOutcome{State: "exhausted", BudgetSpent: true}, want: "budget"},
		{name: "模型出错", in: settleOutcome{State: "blocked", Reason: "model_error"}, want: "model_error"},
		{name: "拒答", in: settleOutcome{State: "blocked", Refused: true}, want: "refused"},
		{name: "链路额度耗尽", in: settleOutcome{State: "blocked", QuotaExhausted: true}, want: "llm_quota_exhausted"},
		{name: "拒答优先于额度耗尽", in: settleOutcome{State: "blocked", Refused: true, QuotaExhausted: true}, want: "refused"},
		{name: "额度耗尽优先于一般的模型错误", in: settleOutcome{State: "blocked", QuotaExhausted: true, Reason: "model_error"}, want: "llm_quota_exhausted"},
		{name: "blocked 但收尾原因不明：按模型错误", in: settleOutcome{State: "blocked"}, want: "model_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := settleReflectionReason(tc.in); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
