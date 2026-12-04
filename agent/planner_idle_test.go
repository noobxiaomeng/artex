package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 连续空轮后追加给规划者的硬指令：不足 1 轮不出；出路按本轮实际的工具表点名——
// conclude_no_high_impact 只在「只做中高危」开着时存在，没有它就不能让模型去调。
func TestPlannerEmptyDirective(t *testing.T) {
	t.Run("连续空轮不足 1 轮：没有指令", func(t *testing.T) {
		if got := plannerEmptyDirective(0, true); got != "" {
			t.Fatalf("不该有指令，实际 %q", got)
		}
	})
	t.Run("有收束工具：三条出路都点名，写明连续了几轮", func(t *testing.T) {
		got := plannerEmptyDirective(2, true)
		for _, want := range []string{"连续 2 轮", "add_intent", "conclude_no_high_impact", "prove_goal"} {
			if !strings.Contains(got, want) {
				t.Fatalf("指令里应有 %q，实际 %q", want, got)
			}
		}
	})
	t.Run("没有收束工具：不提它，改成记录缺口后结束", func(t *testing.T) {
		got := plannerEmptyDirective(3, false)
		if strings.Contains(got, "conclude_no_high_impact") {
			t.Fatalf("本轮没有收束工具，指令不该让模型去调：%q", got)
		}
		for _, want := range []string{"连续 3 轮", "add_intent", "prove_goal", "结束本轮"} {
			if !strings.Contains(got, want) {
				t.Fatalf("指令里应有 %q，实际 %q", want, got)
			}
		}
	})
}

// idleInputRecorder 记下模型这次请求收到的完整对话，然后正常回一轮 end_turn。
type idleInputRecorder struct{ last string }

func (p *idleInputRecorder) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req.Messages)
	p.last = string(raw)
	return func(yield func(llm.StreamEvent, error) bool) { endTurn(yield) }
}

func (p *idleInputRecorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// 走真实 Plan：引擎经 ctx 带上「连续空轮」时，本轮模型收到的输入里有硬指令；没带就没有；
// 终局那一轮（只判目标、不派意图）不追加。
func TestPlanAppendsEmptyStreakDirective(t *testing.T) {
	defer profileNetStubAugment(t)()
	run := func(t *testing.T, ctx context.Context, gated bool) string {
		t.Helper()
		f := newPlanFixture(t)
		rec := &idleInputRecorder{}
		p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
		p.SetSrcLowGate(func() bool { return gated })
		if _, _, err := p.Plan(ctx, f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
			t.Fatalf("planner.Plan: %v", err)
		}
		return rec.last
	}
	t.Run("带连续空轮：本轮输入里有指令", func(t *testing.T) {
		got := run(t, WithPlannerEmptyStreak(t.Context(), 2), false)
		if !strings.Contains(got, "连续 2 轮") || !strings.Contains(got, "空转升级") || !strings.Contains(got, "add_intent") {
			t.Fatalf("模型收到的输入里应有连续空轮的硬指令，实际末尾：%s", idleTail(got, 200))
		}
	})
	t.Run("出路跟着本轮的工具表：没开「只做中高危」就没有收束工具，指令里不提它", func(t *testing.T) {
		got := run(t, WithPlannerEmptyStreak(t.Context(), 2), false)
		if strings.Contains(got, "conclude_no_high_impact") {
			t.Fatalf("本轮没有收束工具，指令却让模型去调：%s", idleTail(got, 200))
		}
	})
	t.Run("出路跟着本轮的工具表：开了「只做中高危」，指令里点名收束工具", func(t *testing.T) {
		got := run(t, WithPlannerEmptyStreak(t.Context(), 2), true)
		if !strings.Contains(got, "conclude_no_high_impact") {
			t.Fatalf("本轮有收束工具，指令里却没有它：%s", idleTail(got, 200))
		}
	})
	t.Run("没带：不出现", func(t *testing.T) {
		if got := run(t, t.Context(), false); strings.Contains(got, "空转升级") {
			t.Fatalf("没带连续空轮就不该有指令，实际末尾：%s", idleTail(got, 200))
		}
	})
	t.Run("终局那一轮：不追加", func(t *testing.T) {
		ctx := WithTaskClock(t.Context(), TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix(), Final: true})
		if got := run(t, WithPlannerEmptyStreak(ctx, 2), false); strings.Contains(got, "空转升级") {
			t.Fatalf("终局那一轮只判目标，不该追加派意图的指令，实际末尾：%s", idleTail(got, 200))
		}
	})
}
