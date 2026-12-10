package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/llmrec"
)

// 任务绑定的会话（复测、报告、整理）的模型调用要记到任务上。用量账本的任务号取自 ctx（llmrec.WithTaskID），
// 会话的 session id（chat-<号> 一类）里没有任务号——任务 #30 里复测与报告会话的 168 次调用因此在 llm_usage 里
// 归不到任何任务（2026-12-10 复盘）。
func TestTaskBoundConversationTurnCarriesItsTaskForUsage(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("chat", "usage task", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	want := strconv.FormatInt(taskID, 10)

	// 首轮：任务号在参数里。
	ctx, err := s.conversationTurnContext(context.Background(), conv, taskID)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(ctx); got != want {
		t.Fatalf("first turn carries usage task %q, want %q", got, want)
	}

	// 追问轮：任务号来自这个会话记住的绑定。
	s.rememberRunTasks(conv.ID, taskID, nil)
	ctx, err = s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(ctx); got != want {
		t.Fatalf("follow-up turn carries usage task %q, want %q", got, want)
	}

	// 任务行已经不在：这一轮仍是为那个任务触发的，用量照旧归它。
	gone := int64(99999999)
	ctx, err = s.conversationTurnContext(context.Background(), conv, gone)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(ctx); got != strconv.FormatInt(gone, 10) {
		t.Fatalf("turn for a deleted task carries usage task %q, want %d", got, gone)
	}
}

// 不挂任务的独立会话不带任务号：用量不归任何任务，也不能归到别的任务上。
func TestPlainConversationTurnCarriesNoTaskForUsage(t *testing.T) {
	s, _, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("chat", "plain session", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	ctx, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(ctx); got != "" {
		t.Fatalf("a plain session carries usage task %q, want none", got)
	}
}

// 一个会话先后为两个任务跑过（合并触发）：追问轮的用量归所绑任务里编号最小的那个——一次调用只能记在一个任务上，
// 首轮也是这个规则（TestUsageOfAMergedRunGoesToTheSmallestTaskOnEveryTurn）。
func TestConversationWithSeveralTasksAttributesUsageToTheSmallestTask(t *testing.T) {
	s, taskA, _ := testCaseServer(t)
	taskB, err := s.m.pg.CreateTask("usage task b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(taskB.ID) })
	conv, err := s.m.pg.CreateConversation("retester", "merged", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if taskB.ID <= taskA {
		t.Skip("the second task did not get a larger id")
	}
	// 队列里编号大的任务排在前面；登记表存下来的是排序后的。
	s.rememberRunTasks(conv.ID, taskB.ID, []int64{taskB.ID, taskA})
	ctx, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(ctx); got != strconv.FormatInt(taskA, 10) {
		t.Fatalf("merged run's follow-up carries usage task %q, want the smallest bound task %d", got, taskA)
	}
}
