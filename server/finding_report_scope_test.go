package server

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/llmrec"
)

// 每个分支各钉一行：挂了任务才收窄；查不到的发现不许改；查库出错原样报。
func TestFindingBelongsToRun(t *testing.T) {
	own, other := int64(7), int64(8)
	lookupErr := errors.New("boom")
	rows := []struct {
		name      string
		finding   *db.DBFinding
		tasks     []int64
		lookupErr error
		refused   bool
	}{
		{"独立会话不收窄", &db.DBFinding{TaskID: &own}, nil, nil, false},
		{"独立会话改没有任务的发现", &db.DBFinding{}, nil, nil, false},
		{"发现属于挂着的任务", &db.DBFinding{TaskID: &own}, []int64{own}, nil, false},
		{"合并运行的任务清单里有它", &db.DBFinding{TaskID: &own}, []int64{other, own}, nil, false},
		{"发现属于别的任务", &db.DBFinding{TaskID: &own}, []int64{other}, nil, true},
		{"挂了任务却改没有任务的发现", &db.DBFinding{}, []int64{other}, nil, true},
		{"行已经不在了（查库没报错）、独立会话", nil, nil, nil, true},
		{"发现读不出来", nil, []int64{other}, nil, true},
		{"查库出错原样返回", nil, nil, lookupErr, true},
	}
	for _, row := range rows {
		err := findingBelongsToRun(row.finding, row.tasks, row.lookupErr)
		if (err != nil) != row.refused {
			t.Errorf("%s: got %v, refused=%v", row.name, err, row.refused)
		}
		if row.lookupErr != nil && !errors.Is(err, row.lookupErr) {
			t.Errorf("%s: got %v, want the lookup error", row.name, err)
		}
	}
}

// update_finding_report 按节点号写、不分任务：挂在任务上的会话（复测、报告）原先能改别的任务的报告
// （2026-12-09 独立复审登记的观察项，2026-12-10 补上）。这一轮挂在任务上时只许改这些任务下的发现；
// 不挂任务的独立会话照旧。
func TestUpdateFindingReportStaysWithinTheBoundTasks(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	original, err := pg.GetFinding(f.FindingID)
	if err != nil || original == nil || original.TaskID == nil {
		t.Fatalf("finding: %+v %v", original, err)
	}
	other, err := pg.CreateTask("another task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(other.ID) })
	input := map[string]any{"finding_id": f.NodeID, "report": "## rewritten report", "evidence_version": original.EvidenceVersion}
	tool := s.toolUpdateFindingReport()

	// 挂在别的任务上：拒，报告不动。
	workflowCall(t, withBoundTask(context.Background(), other.ID), tool, input, true)
	if after, _ := pg.GetFinding(f.FindingID); after == nil || after.Report != original.Report {
		t.Fatalf("a session bound to another task rewrote the report: %+v", after)
	}
	// 挂在发现所属的任务上（合并运行里带着它也算）：照旧能写。
	workflowCall(t, withBoundTask(context.Background(), *original.TaskID), tool, input, false)
	workflowCall(t, withBoundTasks(context.Background(), []int64{other.ID, *original.TaskID}), tool, input, false)
	// 不挂任务的独立会话照旧。
	workflowCall(t, context.Background(), tool, input, false)
}

// 独立会话替某个任务的发现写过一次报告后，追问轮会因为它记下的报告被「反查绑定」到那个任务（流量范围与用量归属要用）；
// 归属校验不能跟着收窄——它不是挂在该任务上起跑的：首轮不受限，追问轮也一样。
// 会话真的挂着任务起跑过（复测、报告、整理）才按那些任务收窄。
func TestOwnershipFollowsTheTasksAConversationWasStartedWith(t *testing.T) {
	s, f, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	original, err := pg.GetFinding(f.FindingID)
	if err != nil || original == nil || original.TaskID == nil {
		t.Fatalf("finding: %+v %v", original, err)
	}
	other, err := pg.CreateTask("another task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(other.ID) })
	conv, err := pg.CreateConversation("chat", "plain chat that once wrote a report", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if err := pg.SetFindingReportConversationID(f.FindingID, conv.ID); err != nil {
		t.Fatal(err)
	}

	ctx, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	// 流量范围照旧：反查到的任务算数。
	if got := runTasksFrom(ctx); len(got) != 1 || got[0] != *original.TaskID {
		t.Fatalf("follow-up traffic scope = %v, want the task behind the recorded report", got)
	}
	// 归属校验不收窄。
	if tasks, set := ownedTasksFrom(ctx); !set || len(tasks) != 0 {
		t.Fatalf("a merely associated follow-up is narrowed to %v (set=%v)", tasks, set)
	}

	s.rememberRunTasks(conv.ID, other.ID, nil)
	ctx, err = s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if tasks, _ := ownedTasksFrom(ctx); len(tasks) != 1 || tasks[0] != other.ID {
		t.Fatalf("a conversation started on a task is narrowed to %v, want %d", tasks, other.ID)
	}
}

// 一次调用只能记在一个任务上：合并运行首轮与追问轮取同一个——所绑任务里编号最小的那个。
func TestUsageOfAMergedRunGoesToTheSmallestTaskOnEveryTurn(t *testing.T) {
	s, taskA, _ := testCaseServer(t)
	taskB, err := s.m.pg.CreateTask("usage task b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(taskB.ID) })
	if taskB.ID <= taskA {
		t.Skip("the second task did not get a larger id")
	}
	conv := &db.Conversation{ID: 0, AgentKey: "mainagent"}
	// 首轮：队首是编号大的那个任务。
	first, err := s.conversationTurnContext(withBoundTasks(context.Background(), []int64{taskB.ID, taskA}), conv, taskB.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(first); got != strconv.FormatInt(taskA, 10) {
		t.Fatalf("first turn carries usage task %s, want the smallest bound task %d", got, taskA)
	}
	// 追问轮：同一个规则。
	s.rememberRunTasks(conv.ID, taskB.ID, []int64{taskB.ID, taskA})
	t.Cleanup(func() { s.forgetBoundRun(conv.ID) })
	followUp, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := llmrec.TaskIDFrom(followUp); got != strconv.FormatInt(taskA, 10) {
		t.Fatalf("follow-up turn carries usage task %s, want the smallest bound task %d", got, taskA)
	}
}

// 挂在任务上触发的一轮（复测、报告、整理）：归属范围是这一轮绑定的任务，触发它的那个任务一定在里面——
// 合并运行里队首不是它的时候最容易漏。
func TestTaskTriggeredTurnOwnsItsTriggerTask(t *testing.T) {
	s, task, _ := testCaseServer(t)
	conv := &db.Conversation{ID: 0, AgentKey: "mainagent"}
	ctx, err := s.conversationTurnContext(context.Background(), conv, task)
	if err != nil {
		t.Fatal(err)
	}
	if tasks, set := ownedTasksFrom(ctx); !set || !slices.Contains(tasks, task) {
		t.Fatalf("a turn triggered by task %d may rewrite the findings of %v (set=%v)", task, tasks, set)
	}
	// 合并运行：队里其余的任务也在里面，触发它的那个不会被遮掉。
	queued := task + 1000
	ctx, err = s.conversationTurnContext(withBoundTasks(context.Background(), []int64{queued}), conv, task)
	if err != nil {
		t.Fatal(err)
	}
	if tasks, _ := ownedTasksFrom(ctx); !slices.Contains(tasks, task) || !slices.Contains(tasks, queued) {
		t.Fatalf("a merged run triggered by task %d may rewrite the findings of %v, want %d and %d", task, tasks, task, queued)
	}
}
