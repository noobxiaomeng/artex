package agent

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/tool"
)

// 预算位置：没有限额的维度不参与；任一维度到 80% 是提醒、到 100% 是用尽。
func TestBudgetLevel(t *testing.T) {
	cases := []struct {
		name   string
		limits Budget
		spent  Spend
		want   Level
	}{
		{"没有限额：花多少都不到提醒线", Budget{}, Spend{Tokens: 1 << 40, Calls: 1 << 30}, LevelOK},
		{"token 79%：不到提醒线", Budget{Tokens: 100}, Spend{Tokens: 79, Calls: 1}, LevelOK},
		{"token 80%：提醒", Budget{Tokens: 100}, Spend{Tokens: 80, Calls: 1}, LevelWarn},
		{"token 99%：仍是提醒", Budget{Tokens: 100}, Spend{Tokens: 99}, LevelWarn},
		{"token 100%：用尽", Budget{Tokens: 100}, Spend{Tokens: 100}, LevelExhausted},
		{"调用数先到 100%：用尽，哪怕 token 还没到提醒线", Budget{Tokens: 1000, Calls: 10}, Spend{Tokens: 100, Calls: 10}, LevelExhausted},
		{"调用数到 80%、token 没到：提醒", Budget{Tokens: 1000, Calls: 10}, Spend{Tokens: 100, Calls: 8}, LevelWarn},
		{"只设了调用数：token 花多少都不参与", Budget{Calls: 10}, Spend{Tokens: 1 << 40, Calls: 7}, LevelOK},
		{"十亿级的数字不溢出", Budget{Tokens: 5_000_000_000}, Spend{Tokens: 4_000_000_000}, LevelWarn},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.limits.Level(tc.spent); got != tc.want {
				t.Fatalf("Level()=%v，应为 %v", got, tc.want)
			}
		})
	}
}

// token = 输入 + 输出；缓存命中已经算在输入里（三家 provider 都这么记），不再加一次。
func TestUsageSpend(t *testing.T) {
	got := SpendOf(llm.Usage{InputTokens: 100, OutputTokens: 20, CacheReadTokens: 80, CacheWriteTokens: 5})
	if got != (Spend{Tokens: 120, Calls: 1}) {
		t.Fatalf("SpendOf()=%+v，应为 token 120、调用 1", got)
	}
}

// 给模型看的百分比：花了就是 1% 起，超了照实写（不封顶）；没设限额的维度不列。
func TestBudgetPercentText(t *testing.T) {
	b := Budget{Tokens: 1000, Calls: 10}
	if got := b.percentText(Spend{Tokens: 1, Calls: 1}); got != "token 1%、调用 10%" {
		t.Fatalf("percentText() = %q", got)
	}
	if got := b.percentText(Spend{Tokens: 5000, Calls: 0}); got != "token 500%、调用 1%" {
		t.Fatalf("超了照实写、没花也是 1%% 起：%q", got)
	}
	if got := (Budget{Tokens: 1000}).percentText(Spend{}); got != "token 1%" {
		t.Fatalf("没设限额的维度不该列：%q", got)
	}
}

func TestIntentBudgetWarnsOnceAt80AndExhaustsAt100(t *testing.T) {
	b := NewIntentBudget(Budget{Tokens: 1000, Calls: 10}, nil)
	if b.crossWarn() {
		t.Fatal("还没花就提醒了")
	}
	b.Record(llm.Usage{InputTokens: 700})
	if b.crossWarn() {
		t.Fatal("70% 不该提醒")
	}
	b.Record(llm.Usage{InputTokens: 100}) // 80%
	if !b.crossWarn() {
		t.Fatal("到 80% 应提醒一次")
	}
	if b.crossWarn() {
		t.Fatal("提醒只做一次")
	}
	if b.Exhausted() || b.SelfExhausted() {
		t.Fatal("80% 还没用尽")
	}
	b.Record(llm.Usage{InputTokens: 200}) // 100%
	if !b.Exhausted() || !b.SelfExhausted() {
		t.Fatal("到 100% 应算用尽")
	}
	if got := b.Spent(); got != (Spend{Tokens: 1000, Calls: 3}) {
		t.Fatalf("Spent()=%+v，应为 token 1000、调用 3", got)
	}
}

// 「因预算拦下」留在活动里的话：标题加上当时的用量；任务用尽那句不带本意图的用量。
func TestIntentBudgetTripSummary(t *testing.T) {
	b := NewIntentBudget(Budget{Tokens: 100, Calls: 10}, nil)
	b.Record(llm.Usage{InputTokens: 85})
	for title, want := range map[string]string{
		budgetWarnTitle:   "【预算提醒】本意图已用 token 85%、调用 10%，拦下一次工具调用，提醒模型收尾",
		budgetIntentTitle: "【意图预算用尽】本意图已用 token 85%、调用 10%，之后的探测类工具调用都被拦住",
		budgetTaskTitle:   "【任务预算用尽】整个任务的预算已用完，之后的探测类工具调用都被拦住",
	} {
		if got := b.tripSummary(title); got != want {
			t.Fatalf("tripSummary(%s) = %q，期望 %q", title, got, want)
		}
	}
}

// newBudgetHooksForTest 是没有 inner 的预算钩子，trips 收下每次「因预算拦下」的标题。
func newBudgetHooksForTest(limits Budget, taskDone func() bool) (*budgetHooks, *[]string) {
	trips := &[]string{}
	h := newBudgetHooks(nil, NewIntentBudget(limits, taskDone), func(title string) {
		*trips = append(*trips, title)
	})
	return h, trips
}

// budgetRunTool 让一次工具调用完整走过钩子：前置放行才走后置。返回前置是否拦下。
func budgetRunTool(h *budgetHooks, name string) bool {
	block, _, _ := h.PreToolUse(context.Background(), name, []byte(`{}`))
	if block {
		return true
	}
	h.PostToolUse(context.Background(), name, []byte(`{}`), []byte(`"ok"`), false)
	return false
}

func TestBudgetHooksWarnOnceThenKeepAllowing(t *testing.T) {
	h, trips := newBudgetHooksForTest(Budget{Calls: 10}, nil)
	for range 7 {
		h.budget.Record(llm.Usage{InputTokens: 1})
	}
	if budgetRunTool(h, "Bash") {
		t.Fatal("70% 时不该拦")
	}
	h.budget.Record(llm.Usage{InputTokens: 1}) // 80%
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
	if !block {
		t.Fatal("刚过 80% 的那一次工具调用应被拦下，借它把提醒带给模型")
	}
	for _, want := range []string{"预算提醒", "调用 80%", "本次工具调用没有执行", "record_fact"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("提醒里应有 %q，实际 %q", want, msg)
		}
	}
	if strings.Contains(msg, "token") {
		t.Fatalf("token 没设限额，提醒里不该列它：%q", msg)
	}
	if len(*trips) != 1 || (*trips)[0] != budgetWarnTitle {
		t.Fatalf("提醒应通知一次，实际 %v", *trips)
	}
	if budgetRunTool(h, "Bash") {
		t.Fatal("提醒只拦那一次，之后照常放行")
	}
	if len(*trips) != 1 {
		t.Fatalf("不该重复通知，实际 %v", *trips)
	}
}

func TestBudgetHooksBlockUntilRunEndsWhenIntentExhausted(t *testing.T) {
	h, trips := newBudgetHooksForTest(Budget{Tokens: 100}, nil)
	h.budget.Record(llm.Usage{InputTokens: 100})
	for _, name := range []string{"Bash", "curl_probe"} {
		block, msg, _ := h.PreToolUse(context.Background(), name, []byte(`{}`))
		if !block || !strings.Contains(msg, "意图预算用尽") {
			t.Fatalf("%s 应被拦并写明意图预算用尽，实际 block=%v msg=%q", name, block, msg)
		}
	}
	if len(*trips) != 1 || (*trips)[0] != budgetIntentTitle {
		t.Fatalf("用尽只通知一次，实际 %v", *trips)
	}
	for _, name := range []string{"record_fact", "insert_assets", "report_finding", "record_intelligence"} {
		if block, _, _ := h.PreToolUse(context.Background(), name, []byte(`{}`)); block {
			t.Fatalf("写回类工具 %s 永不该被预算层拦", name)
		}
	}
	if !h.budget.SelfExhausted() {
		t.Fatal("自身到 100% 应算用尽")
	}
}

// 任务级用尽时，在跑的 worker 也被拦——不管这条意图自己有没有设预算。
func TestBudgetHooksBlockWhenTaskBudgetExhausted(t *testing.T) {
	var taskDone atomic.Bool
	h, trips := newBudgetHooksForTest(Budget{}, func() bool { return taskDone.Load() })
	if budgetRunTool(h, "Bash") {
		t.Fatal("任务没用尽时不该拦")
	}
	taskDone.Store(true)
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
	if !block || !strings.Contains(msg, "任务预算用尽") {
		t.Fatalf("任务预算用尽后应被拦并写明原因，实际 block=%v msg=%q", block, msg)
	}
	if len(*trips) != 1 || (*trips)[0] != budgetTaskTitle {
		t.Fatalf("应通知一次任务预算用尽，实际 %v", *trips)
	}
	if h.budget.SelfExhausted() || !h.budget.Exhausted() {
		t.Fatal("是任务用尽，不是这条意图自己花到了上限")
	}
	if block, _, _ := h.PreToolUse(context.Background(), "record_fact", []byte(`{}`)); block {
		t.Fatal("任务用尽后写回类工具仍要放行，worker 正要把成果落库")
	}
}

func TestBudgetHooksRespectInner(t *testing.T) {
	inner := &idleFakeInner{preBlock: true, stopPrevent: true, stopBlocking: []string{"inner says continue"}}
	h, trips := newBudgetHooksForTest(Budget{Tokens: 1}, nil)
	h.inner = inner
	h.budget.Record(llm.Usage{InputTokens: 100})
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", []byte(`{}`))
	if !block || msg != "inner blocked" {
		t.Fatalf("inner 拦了就按 inner 的意思，实际 block=%v msg=%q", block, msg)
	}
	if len(*trips) != 0 {
		t.Fatalf("inner 说了算，预算层不该再出通知，实际 %v", *trips)
	}
	h.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`"ok"`), false)
	prevent, blocking, _ := h.Stop(context.Background(), nil)
	if inner.post.Load() != 1 || inner.stop.Load() != 1 {
		t.Fatalf("后置与 Stop 应原样交给 inner，实际 post=%d stop=%d", inner.post.Load(), inner.stop.Load())
	}
	if !prevent || len(blocking) != 1 {
		t.Fatalf("Stop 应原样返回 inner 的结论，实际 prevent=%v blocking=%v", prevent, blocking)
	}
}

func TestIntentBudgetContext(t *testing.T) {
	b := NewIntentBudget(Budget{}, nil)
	if intentBudgetFrom(WithIntentBudget(t.Context(), b)) != b {
		t.Fatal("WithIntentBudget 之后应能取回同一个账本")
	}
	if intentBudgetFrom(t.Context()) != nil {
		t.Fatal("没挂账本的 ctx 应取到 nil")
	}
	const line = "【任务预算】已用 62%"
	if plannerBudgetLine(WithPlannerBudgetLine(t.Context(), line)) != line {
		t.Fatal("预算行应原样带到规划者")
	}
	if plannerBudgetLine(WithPlannerBudgetLine(t.Context(), "  ")) != "" {
		t.Fatal("空白预算行等于没带")
	}
	if plannerBudgetLine(t.Context()) != "" {
		t.Fatal("没带预算行应是空串")
	}
}

// 走真实 Plan：ctx 带预算行时追加在本轮输入末尾；没带就没有；终局那一轮不追加。
func TestPlanAppendsBudgetLine(t *testing.T) {
	defer profileNetStubAugment(t)()
	run := func(t *testing.T, ctx context.Context) string {
		t.Helper()
		f := newPlanFixture(t)
		rec := &idleInputRecorder{}
		p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
		if _, _, err := p.Plan(ctx, f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		return rec.last
	}
	const line = "【任务预算】已用 62%"
	t.Run("带预算行：本轮输入里有", func(t *testing.T) {
		got := run(t, WithPlannerBudgetLine(t.Context(), line))
		if !strings.Contains(got, line) {
			t.Fatalf("模型收到的输入里应有预算行，实际末尾：%s", idleTail(got, 200))
		}
	})
	t.Run("没带：不出现", func(t *testing.T) {
		if got := run(t, t.Context()); strings.Contains(got, "任务预算") {
			t.Fatalf("没带预算行就不该有，实际末尾：%s", idleTail(got, 200))
		}
	})
	t.Run("终局那一轮：不追加", func(t *testing.T) {
		ctx := WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix(), Final: true})
		if got := run(t, WithPlannerBudgetLine(ctx, line)); strings.Contains(got, "已用 62%") {
			t.Fatalf("终局那一轮只判目标，不该带预算行，实际末尾：%s", idleTail(got, 200))
		}
	})
}

// 走真实 Worker.Execute：ctx 上挂着这次 run 的预算账本时，预算用尽后假模型的探针调用一次都不执行，
// 拦截回传进了模型上下文，活动里留一条说明；没挂账本时探针照常执行、钩子链原样不动。
func TestWorkerBudgetHookStopsProbeWhenIntentExhausted(t *testing.T) {
	defer profileNetStubAugment(t)()
	run := func(t *testing.T, limits Budget) (int64, []string, []string) {
		t.Helper()
		_, ts, expID, intent := profileNetStore(t)
		var runs atomic.Int64
		probe := tool.Build(tool.Spec{Name: "IdleProbe", Description: "不写回的探针", Schema: map[string]any{"type": "object"},
			Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
				runs.Add(1)
				return tool.Text("probed"), nil
			}})
		provider := &idleScriptedProvider{probeTurns: 4}
		w := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 8, probe)
		w.SetRunTimeout(30 * time.Second)
		ctx := t.Context()
		if limits != (Budget{}) {
			b := NewIntentBudget(limits, nil)
			b.Record(llm.Usage{InputTokens: 100}) // 这条意图的 token 预算一开场就已用尽
			ctx = WithIntentBudget(ctx, b)
		}
		var noted []string
		if _, _, err := w.Execute(ctx, "worker", expID, nil, ts, intent, nil, func(a db.Activity) {
			if a.Kind == "text" && strings.Contains(a.Summary, "预算") {
				noted = append(noted, a.Summary)
			}
		}, nil, nil); err != nil {
			t.Fatalf("worker.Execute: %v", err)
		}
		return runs.Load(), provider.requests, noted
	}
	t.Run("预算用尽：探针一次都不执行，模型看得到拦截回传，活动里留一条", func(t *testing.T) {
		runs, requests, noted := run(t, Budget{Tokens: 100})
		if runs != 0 {
			t.Fatalf("预算已用尽，探针不该执行，实际执行 %d 次", runs)
		}
		if len(requests) != 5 {
			t.Fatalf("模型应被请求 5 次（4 次调工具都被拦 + 1 次收尾），实际 %d", len(requests))
		}
		last := requests[len(requests)-1]
		if !strings.Contains(last, "Blocked by hook:") || !strings.Contains(last, "意图预算用尽") {
			t.Fatalf("模型最后一次请求里应带着被拦的回传，实际对话末尾：%s", idleTail(last, 300))
		}
		if len(noted) != 1 || !strings.Contains(noted[0], "token 100%") {
			t.Fatalf("活动里应恰好有一条写明用量的说明，实际 %d 条：%v", len(noted), noted)
		}
	})
	t.Run("没挂预算：探针每次都执行，模型看不到预算", func(t *testing.T) {
		runs, requests, noted := run(t, Budget{})
		if runs != 4 {
			t.Fatalf("没挂预算时探针应执行 4 次，实际 %d", runs)
		}
		for _, req := range requests {
			if strings.Contains(req, "预算") {
				t.Fatal("没挂预算就不该有预算相关的回传")
			}
		}
		if noted != nil {
			t.Fatalf("没挂预算时不该有预算活动，实际 %v", noted)
		}
	})
}

// 终局那一轮的收尾词按停止原因挑：预算结算时不提「超时」。
func TestPlanFinalRoundWordsFollowStopReason(t *testing.T) {
	defer profileNetStubAugment(t)()
	run := func(t *testing.T, tc TaskClock) string {
		t.Helper()
		f := newPlanFixture(t)
		rec := &idleInputRecorder{}
		p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
		ctx := WithTaskClock(t.Context(), tc)
		if _, _, err := p.Plan(ctx, f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		return rec.last
	}
	deadline := time.Now().Add(time.Hour).Unix()
	t.Run("到点：任务超时收尾词", func(t *testing.T) {
		got := run(t, TaskClock{DeadlineUnix: deadline, Final: true})
		if !strings.Contains(got, "已到达超时上限") || strings.Contains(got, "预算已用完") {
			t.Fatalf("到点的终局轮应用任务超时收尾词，实际：%s", idleTail(got, 400))
		}
	})
	t.Run("预算结算：预算收尾词", func(t *testing.T) {
		got := run(t, TaskClock{DeadlineUnix: deadline, Final: true, StopReason: db.StopReasonBudget})
		if !strings.Contains(got, "整个任务的预算已用完") || strings.Contains(got, "超时上限") {
			t.Fatalf("预算结算的终局轮应用预算收尾词，实际：%s", idleTail(got, 400))
		}
	})
}
