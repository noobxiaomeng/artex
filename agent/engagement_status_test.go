package agent

import (
	"context"
	"strings"
	"testing"
	"time"
)

// 作战阶段状态经 ctx 带给规划者：只承载一段不透明字符串，agent 不 import engagement。

func TestWithEngagementStatus(t *testing.T) {
	ctx := WithEngagementStatus(t.Context(), "【作战阶段状态】第 1/5")
	if got := engagementStatus(ctx); got != "【作战阶段状态】第 1/5" {
		t.Fatalf("应取回原文：%q", got)
	}
	if got := engagementStatus(WithEngagementStatus(t.Context(), "   \n\t ")); got != "" {
		t.Fatalf("空白等于没带：%q", got)
	}
	if got := engagementStatus(t.Context()); got != "" {
		t.Fatalf("没挂时是空串：%q", got)
	}
}

// 走真实 Plan：ctx 上挂着阶段状态时，本轮 user 输入里有它；没挂就没有。
func TestPlanAppendsEngagementStatus(t *testing.T) {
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
	const status = "【作战阶段状态】当前阶段：第 2/5 阶段「全清单轻量分诊」"
	t.Run("带了：本轮输入里有", func(t *testing.T) {
		got := run(t, WithEngagementStatus(t.Context(), status))
		if !strings.Contains(got, "第 2/5 阶段") {
			t.Fatalf("模型收到的输入里应有阶段状态，实际末尾：%s", idleTail(got, 300))
		}
	})
	t.Run("没带：不出现", func(t *testing.T) {
		// 用带书名括号的完整标记（与 engagement.StatusMarker 逐字相同）：agent 包不许 import
		// engagement（分层约束），所以这里写字面量，但取整段标记避免同词误红。
		if got := run(t, t.Context()); strings.Contains(got, "【作战阶段状态】") {
			t.Fatalf("没带阶段状态就不该有，实际末尾：%s", idleTail(got, 300))
		}
	})
}

// 顺序：阶段状态在态势之后、空轮硬指令与预算行之前（硬约束保持最高 recency）。
func TestPlanEngagementStatusBeforeBudgetLine(t *testing.T) {
	defer profileNetStubAugment(t)()
	f := newPlanFixture(t)
	rec := &idleInputRecorder{}
	p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
	const status = "【作战阶段状态】当前阶段：第 2/5 阶段「全清单轻量分诊」"
	const line = "【任务预算】已用 62%"
	ctx := WithPlannerBudgetLine(WithEngagementStatus(WithPlannerEmptyStreak(t.Context(), 2), status), line)
	if _, _, err := p.Plan(ctx, f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
		t.Fatalf("planner.Plan: %v", err)
	}
	got := rec.last
	s, b, e := strings.Index(got, status), strings.Index(got, line), strings.Index(got, "连续 2 轮")
	if s < 0 || b < 0 || e < 0 {
		t.Fatalf("三段都该在输入里：status=%d budget=%d empty=%d", s, b, e)
	}
	if !(s < e && e < b) {
		t.Fatalf("顺序应是 阶段状态 → 空轮硬指令 → 预算行，实际 status=%d empty=%d budget=%d", s, e, b)
	}
}

// 终局那一轮不追加 status：与同函数里的空轮硬指令、预算行同款带 !tc.Final。
// 终局轮的输入开头就写着「本轮不派发新意图」，status 若追在它之后会以最高 recency 反过来
// 压住终局约束（设计 §3.4）。调用点本来就不挂 ctx，这里是同函数内的第二道防御。
func TestPlanNoEngagementStatusInFinalRound(t *testing.T) {
	defer profileNetStubAugment(t)()
	f := newPlanFixture(t)
	rec := &idleInputRecorder{}
	p := NewPlanner(rec, "test-model", t.TempDir(), nil, 0, 3)
	const status = "【作战阶段状态】当前阶段：第 2/5 阶段「全清单轻量分诊」"
	ctx := WithTaskClock(WithEngagementStatus(t.Context(), status),
		TaskClock{DeadlineUnix: time.Now().Add(time.Hour).Unix(), Final: true})
	if _, _, err := p.Plan(ctx, f.taskID, nil, f.ts, "找出可利用的高危问题", nil, nil); err != nil {
		t.Fatalf("planner.Plan: %v", err)
	}
	if strings.Contains(rec.last, "【作战阶段状态】") {
		t.Fatalf("终局那一轮不该带阶段状态，实际末尾：%s", idleTail(rec.last, 300))
	}
	if !strings.Contains(rec.last, "本轮不派发新意图") {
		t.Fatalf("前置：应是终局轮输入，实际末尾：%s", idleTail(rec.last, 300))
	}
}
