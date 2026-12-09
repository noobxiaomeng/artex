package server

import (
	"context"
	"slices"
	"strings"
	"testing"
)

// A long task goal repeated per event was the dominant bloat. These tests pin the
// fix: the task-context header (description + goal) is rendered ONCE per task, no
// matter how many same-task fires are merged.

const longGoal = "拿到题目 f2-05 的受保护 flag 并通过 submit_flag 提交；本题密文已高度收敛，flag 只能由二进制内嵌数据派生……" // 代表那段几千字的继承事实

func sameTaskFires(n int) []triggeredRun {
	items := make([]triggeredRun, n)
	for i := range items {
		items[i] = triggeredRun{
			agentKey: "tec_benchmark", taskID: 72, taskDesc: "f2-05 逆向", taskGoal: longGoal,
			message: "【本次由工具调用触发】\n工具: submit_flag\n入参: {...}\n返回: {correct:false}", mergeable: true,
		}
	}
	return items
}

func TestMergeAllRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeAllRuns(sameTaskFires(39))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a merged-all run, got %d", got)
	}
	if strings.Count(out.message, "── 触发 ") < 1 || !strings.Contains(out.message, "触发 39") {
		t.Fatalf("all 39 event bodies should be present: %q", out.message)
	}
	// A merged run embeds its header inline, so finalTriggerMessage must not re-add it.
	if out.taskDesc != "" || out.taskGoal != "" {
		t.Fatalf("merged run must clear taskDesc/taskGoal to avoid a duplicate header")
	}
	if finalTriggerMessage(out) != out.message {
		t.Fatalf("finalTriggerMessage must not prepend another header for a merged run")
	}
}

func TestMergeAllRunsGroupsInterleavedTasks(t *testing.T) {
	// Fires from two tasks arriving interleaved (A,B,A,B) must still carry each
	// task's context exactly once — grouping, not per-event repetition.
	mk := func(id int64, goal string) triggeredRun {
		return triggeredRun{agentKey: "a", taskID: id, taskDesc: "d", taskGoal: goal, message: "body", mergeable: true}
	}
	out := mergeAllRuns([]triggeredRun{mk(1, "GOAL_A"), mk(2, "GOAL_B"), mk(1, "GOAL_A"), mk(2, "GOAL_B")})
	if got := strings.Count(out.message, "GOAL_A"); got != 1 {
		t.Fatalf("task #1 goal should appear once despite interleaving, got %d", got)
	}
	if got := strings.Count(out.message, "GOAL_B"); got != 1 {
		t.Fatalf("task #2 goal should appear once despite interleaving, got %d", got)
	}
	if !strings.Contains(out.message, "共 2 个任务") {
		t.Fatalf("header should report 2 tasks: %q", out.message)
	}
	if got := strings.Count(out.message, "── 触发 "); got != 4 {
		t.Fatalf("all 4 event bodies should be present, got %d", got)
	}
	// Every task of the merged run travels with it, in first-seen order.
	if out.taskID != 1 || !out.multiTask || !slices.Equal(out.taskIDs, []int64{1, 2}) {
		t.Fatalf("merged run must carry every task in first-seen order: taskID=%d multiTask=%v taskIDs=%v", out.taskID, out.multiTask, out.taskIDs)
	}
}

// The turn context of a merged run must carry every bound task, not only the
// first one its interception records are tagged with. Every task-bound run,
// merged or not, is remembered for the follow-up turns of its conversation.
func TestConversationSyncContextCarriesEveryBoundTask(t *testing.T) {
	tests := []struct {
		name     string
		run      triggeredRun
		wantCtx  []int64
		wantKept []int64
	}{
		{
			name:     "a single-task run needs no list of its own",
			run:      triggeredRun{taskID: 10},
			wantKept: []int64{10},
		},
		{
			name:     "a merged run carries and keeps every bound task",
			run:      triggeredRun{taskID: 10, taskIDs: []int64{10, 20}},
			wantCtx:  []int64{10, 20},
			wantKept: []int64{10, 20},
		},
		{
			name:     "an interval fire first in a merged queue is no task",
			run:      triggeredRun{taskIDs: []int64{0, 20}},
			wantCtx:  []int64{0, 20},
			wantKept: []int64{20},
		},
		{
			name: "an interval fire without a task is not remembered",
			run:  triggeredRun{},
		},
	}
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Server{ctx: t.Context(), chatCancel: map[string]context.CancelCauseFunc{}}
			conversationID := int64(100 + i)
			ctx, cancel := s.conversationSyncContext(conversationID, "conv", tt.run, nil)
			defer cancel(nil)
			if got := boundTasksFrom(ctx); !slices.Equal(got, tt.wantCtx) {
				t.Fatalf("run context carries %v, want %v", got, tt.wantCtx)
			}
			if got := s.boundRunOf(conversationID); !slices.Equal(got, tt.wantKept) {
				t.Fatalf("run remembered as %v, want %v", got, tt.wantKept)
			}
		})
	}
}

// Runs of the same conversation accumulate: a follow-up turn must not lose
// sight of a task an earlier run of the conversation handled, the same way the
// reports, retests and review runs recorded in it keep counting after a restart.
func TestBoundRunTasksAccumulateAcrossRuns(t *testing.T) {
	s := &Server{ctx: t.Context(), chatCancel: map[string]context.CancelCauseFunc{}}
	for _, run := range []triggeredRun{{taskID: 10}, {taskIDs: []int64{10, 20}}, {taskID: 30}, {}} {
		ctx, cancel := s.conversationSyncContext(8, "conv-8", run, nil)
		// The run itself only ever sees the tasks of that run.
		if run.taskID == 30 && boundTasksFrom(ctx) != nil {
			t.Fatalf("a single-task run must not carry the accumulated list: %v", boundTasksFrom(ctx))
		}
		cancel(nil)
	}
	if got := s.boundRunOf(8); !slices.Equal(got, []int64{10, 20, 30}) {
		t.Fatalf("conversation remembered as %v, want every task its runs were bound to", got)
	}
	// A merged run arriving after that still carries only its own tasks on its
	// first turn; the accumulated set is what the follow-up turns see.
	ctx, cancel := s.conversationSyncContext(8, "conv-8", triggeredRun{taskID: 10, taskIDs: []int64{10, 40}}, nil)
	cancel(nil)
	if got := boundTasksFrom(ctx); !slices.Equal(got, []int64{10, 40}) {
		t.Fatalf("merged run context carries %v, want only its own tasks", got)
	}
	if got := s.boundRunOf(8); !slices.Equal(got, []int64{10, 20, 30, 40}) {
		t.Fatalf("conversation remembered as %v, want every task its runs were bound to", got)
	}
}

func TestMergeTriggeredRunsWritesTaskGoalOnce(t *testing.T) {
	out := mergeTriggeredRuns(sameTaskFires(5))
	if got := strings.Count(out.message, longGoal); got != 1 {
		t.Fatalf("same-task goal should appear exactly once in a by-task merge, got %d", got)
	}
}

func TestFinalTriggerMessageSingleFirePrependsHeaderOnce(t *testing.T) {
	item := sameTaskFires(1)[0]
	msg := finalTriggerMessage(item)
	if got := strings.Count(msg, longGoal); got != 1 {
		t.Fatalf("single fire should carry the task goal exactly once, got %d", got)
	}
	if !strings.HasPrefix(msg, "【任务 #72") {
		t.Fatalf("single fire should be prefixed with the task-context header: %q", msg)
	}
}

func TestTaskContextHeaderEmptyForIntervalFire(t *testing.T) {
	if h := taskContextHeader(0, "", ""); h != "" {
		t.Fatalf("interval/none trigger (no task) must produce no header, got %q", h)
	}
	// An interval fire's message must pass through untouched.
	item := triggeredRun{message: "定时触发正文"}
	if finalTriggerMessage(item) != "定时触发正文" {
		t.Fatalf("interval fire message must pass through unchanged")
	}
}

func TestTaskContextHeaderTruncatesLongGoal(t *testing.T) {
	huge := strings.Repeat("很", 5000)
	h := taskContextHeader(72, "d", huge)
	if len([]rune(h)) > 800 { // 200 desc + 500 goal + 截断标记/装饰，远小于 5000
		t.Fatalf("header should be bounded even for a huge goal, got %d runes", len([]rune(h)))
	}
}
