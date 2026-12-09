package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/traffic"
	actool "github.com/Autumn-27/norma/tool"
)

func TestSandboxTargetForTrigger(t *testing.T) {
	task := sandboxTargetForTrigger("reporter", 5, false, 18)
	if task.Scope != sandbox.ScopeTask || task.OwnerID != "5" {
		t.Fatalf("reporter task = %+v", task)
	}
	merged := sandboxTargetForTrigger("reporter", 5, true, 19)
	if merged.Scope != sandbox.ScopeSession || merged.OwnerID != "conv-19" {
		t.Fatalf("multi-task reporter = %+v", merged)
	}
	other := sandboxTargetForTrigger("auto", 5, false, 20)
	if other.Scope != sandbox.ScopeSession || other.OwnerID != "conv-20" {
		t.Fatalf("non-reporter = %+v", other)
	}
	noTask := sandboxTargetForTrigger("reporter", 0, false, 21)
	if noTask.Scope != sandbox.ScopeSession || noTask.OwnerID != "conv-21" {
		t.Fatalf("reporter without task = %+v", noTask)
	}
}

func TestResolveConversationSandbox(t *testing.T) {
	savedTask := &db.Conversation{ID: 18, SandboxScope: "task", SandboxOwnerID: "5"}
	scope, owner := resolveConversationSandbox(savedTask, 9, true)
	if scope != "task" || owner != "5" {
		t.Fatalf("stored task binding must win, got %s %s", scope, owner)
	}

	savedSession := &db.Conversation{ID: 19, SandboxScope: "session", SandboxOwnerID: "conv-19"}
	scope, owner = resolveConversationSandbox(savedSession, 5, true)
	if scope != "session" || owner != "conv-19" {
		t.Fatalf("stored session binding must win over findings, got %s %s", scope, owner)
	}

	historical := &db.Conversation{ID: 20}
	scope, owner = resolveConversationSandbox(historical, 7, true)
	if scope != "task" || owner != "7" {
		t.Fatalf("historical finding fallback = %s %s", scope, owner)
	}

	plain := &db.Conversation{ID: 21}
	scope, owner = resolveConversationSandbox(plain, 0, false)
	if scope != "session" || owner != "conv-21" {
		t.Fatalf("plain conversation = %s %s", scope, owner)
	}
}

func TestConversationListReturnsSandboxTarget(t *testing.T) {
	s, _ := newRetestServer(t)
	pg := s.m.pg
	task, err := pg.CreateTask("conversation sandbox api", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	reporter, err := pg.CreateConversation("reporter", "historical report", nil)
	if err != nil {
		t.Fatal(err)
	}
	merged, err := pg.CreateConversation("reporter", "merged report", nil)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := pg.CreateConversation("auto", "plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE report_conversation_id IN ($1,$2)`, reporter.ID, merged.ID)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id IN ($1,$2,$3)`, reporter.ID, merged.ID, plain.ID)
		_ = pg.DeleteTask(task.ID)
	})

	fid, err := pg.AddFinding(task.ID, 0, "xss", "name", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingReportConversationID(fid, reporter.ID); err != nil {
		t.Fatal(err)
	}
	mergedFinding, err := pg.AddFinding(task.ID, 0, "xss", "name", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingReportConversationID(mergedFinding, merged.ID); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetConversationSandbox(merged.ID, "session", "conv-"+strconv.FormatInt(merged.ID, 10)); err != nil {
		t.Fatal(err)
	}

	w := retestRequest(s.pgListConversations, http.MethodGet, 0, "")
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body)
	}
	var body struct {
		Conversations []conversationListItem `json:"conversations"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	found := map[int64]conversationListItem{}
	for _, item := range body.Conversations {
		if item.ID == reporter.ID || item.ID == merged.ID || item.ID == plain.ID {
			found[item.ID] = item
		}
	}
	if len(found) != 3 {
		t.Fatalf("found %d conversations", len(found))
	}
	if found[reporter.ID].SandboxScope != "task" || found[reporter.ID].SandboxOwnerID != strconv.FormatInt(task.ID, 10) {
		t.Fatalf("historical reporter = %+v", found[reporter.ID].Conversation)
	}
	if found[merged.ID].SandboxScope != "session" || found[merged.ID].SandboxOwnerID != "conv-"+strconv.FormatInt(merged.ID, 10) {
		t.Fatalf("stored multi-task session = %+v", found[merged.ID].Conversation)
	}
	if found[plain.ID].SandboxScope != "session" || found[plain.ID].SandboxOwnerID != "conv-"+strconv.FormatInt(plain.ID, 10) {
		t.Fatalf("plain conversation = %+v", found[plain.ID].Conversation)
	}
}

// A follow-up turn carries no trigger task ID. It is bound to whatever the
// server can tie the conversation to: a merged run remembered in this process,
// the saved task sandbox binding, or the tasks behind the reports, retests and
// review runs recorded in it.
func TestConversationBoundTasksFollowPersistedData(t *testing.T) {
	s, taskA, ids := testCaseServer(t)
	pg := s.m.pg
	taskB, err := pg.CreateTask("case server b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	findingB, err := pg.AddFinding(taskB.ID, 0, "SQLi", "login", "high", "id param", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	conversations := map[string]*db.Conversation{}
	// The retest and review conversations only hand back their id once created:
	// record it before asserting, so a failed assertion still lets the cleanup
	// delete what was created.
	var tiedConvIDs []int64
	for _, name := range []string{"plain", "bound", "reported", "merged"} {
		if conversations[name], err = pg.CreateConversation("chat", name, nil); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		ids := append([]int64{conversations["plain"].ID, conversations["bound"].ID, conversations["reported"].ID, conversations["merged"].ID}, tiedConvIDs...)
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id = ANY($1::bigint[])`, ids)
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, taskB.ID)
		_ = pg.DeleteTask(taskB.ID)
	})
	if err := pg.SetConversationSandbox(conversations["bound"].ID, "task", strconv.FormatInt(taskA, 10)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []int64{ids[0], findingB} {
		if err := pg.SetFindingReportConversationID(id, conversations["reported"].ID); err != nil {
			t.Fatal(err)
		}
	}

	bound := func(c *db.Conversation) []int64 {
		t.Helper()
		tasks, err := s.conversationBoundTasks(c)
		if err != nil {
			t.Fatal(err)
		}
		return tasks
	}
	// 追问轮的真实形状：handler 经 convByID → GetConversation 重读会话行，不做回退填充。
	row := func(id int64) *db.Conversation {
		t.Helper()
		c, err := pg.GetConversation(id)
		if err != nil || c == nil {
			t.Fatalf("conversation %d: %v", id, err)
		}
		return c
	}
	if got := bound(row(conversations["plain"].ID)); got != nil {
		t.Fatalf("plain conversation is bound to %v", got)
	}
	if got := bound(row(conversations["bound"].ID)); !slices.Equal(got, []int64{taskA}) {
		t.Fatalf("task sandbox binding = %v, want task %d", got, taskA)
	}
	if got := bound(row(conversations["reported"].ID)); !slices.Equal(got, []int64{taskA, taskB.ID}) {
		t.Fatalf("reports written in a session-bound conversation = %v, want tasks %d and %d", got, taskA, taskB.ID)
	}
	// A retest conversation is tied to its task by the retest row alone: it has
	// no sandbox binding and writes no report.
	_, retestConv, created, err := pg.CreateFindingRetest(t.Context(), findingB, "")
	if err != nil || !created || retestConv == nil {
		t.Fatalf("create retest: created=%v err=%v", created, err)
	}
	tiedConvIDs = append(tiedConvIDs, retestConv.ID)
	if got := bound(row(retestConv.ID)); !slices.Equal(got, []int64{taskB.ID}) {
		t.Fatalf("retest conversation = %v, want task %d", got, taskB.ID)
	}
	// A queued review run ("漏洞整理") is tied to its task by the review-run row,
	// before it has ever started and again after a restart.
	reservations, err := pg.CreateFindingCaseReviews(t.Context(), map[int64][]int64{taskB.ID: {findingB}})
	if err != nil {
		t.Fatalf("create review run: %v", err)
	}
	for _, r := range reservations {
		tiedConvIDs = append(tiedConvIDs, r.ConversationID)
	}
	if len(reservations) != 1 {
		t.Fatalf("create review run: %d reservations, want 1", len(reservations))
	}
	reviewConvID := reservations[0].ConversationID
	if got := bound(row(reviewConvID)); !slices.Equal(got, []int64{taskB.ID}) {
		t.Fatalf("review-run conversation = %v, want task %d", got, taskB.ID)
	}
	s.rememberBoundRun(conversations["merged"].ID, []int64{7, 8})
	if got := bound(conversations["merged"]); !slices.Equal(got, []int64{7, 8}) {
		t.Fatalf("merged run remembered in this process = %v", got)
	}
}

// "Unknown" is not "none": when the binding cannot be read, the turn still
// runs and only the traffic tools refuse, instead of reading as if this were a
// plain session.
func TestConversationTurnContextRefusesTrafficWhenBindingIsUnknown(t *testing.T) {
	closed, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	assertIsolatedPostgres(t, closed)
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	s := &Server{m: &Manager{pg: closed}}

	ctx, err := s.conversationTurnContext(context.Background(), &db.Conversation{ID: 1, AgentKey: "reporter"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if reason, ok := trafficRefusalFrom(ctx); !ok || reason == "" {
		t.Fatalf("an unknown binding must refuse traffic: reason=%q marked=%v", reason, ok)
	}
	base := actool.Build(actool.Spec{
		Name: "traffic_get",
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			return actool.Text("must not reach base tool"), nil
		},
	})
	tools := taskTrafficTools([]actool.CoreTool{base}, func(int64) ([]string, error) { return nil, nil })
	result, err := tools[0].Call(ctx, json.RawMessage(`{"id":"exchange-1"}`), nil)
	if err != nil || !result.IsError || strings.Contains(result.Flatten(), "must not reach") {
		t.Fatalf("result=%q err=%v", result.Flatten(), err)
	}
	if _, ok := trafficRefusalFrom(context.Background()); ok {
		t.Fatal("a context nobody marked must not refuse")
	}
}

// The human follow-up path starts a turn with taskID 0: the traffic scope must
// still follow the tasks the conversation is bound to.
func TestConversationTurnContextBindsFollowUpTurnToItsTasks(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "follow-up", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	if err := s.m.pg.SetConversationSandbox(conv.ID, "task", strconv.FormatInt(taskID, 10)); err != nil {
		t.Fatal(err)
	}
	// 追问轮的真实形状：handler 经 convByID → GetConversation 重读会话行，不做回退填充。
	if conv, err = s.m.pg.GetConversation(conv.ID); err != nil || conv == nil {
		t.Fatalf("conversation: %v", err)
	}

	ctx, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundTasksFrom(ctx); !slices.Equal(got, []int64{taskID}) {
		t.Fatalf("follow-up turn is bound to %v, want task %d", got, taskID)
	}
}

// A merged run carries every task it covers. When its first task's row is gone
// the turn runs without a profile, but the whole set must survive: wrapping the
// context with the first task alone would hide the other tasks from the reporter.
func TestConversationTurnContextKeepsMergedTasksWhenFirstTaskRowIsGone(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "gone-merged", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	gone := taskID + 1_000_000

	ctx, err := s.conversationTurnContext(withBoundTasks(context.Background(), []int64{gone, taskID}), conv, gone)
	if err != nil {
		t.Fatal(err)
	}
	if bound := boundTasksFrom(ctx); !slices.Equal(bound, []int64{gone, taskID}) {
		t.Fatalf("merged set replaced by %v, want every bound task", bound)
	}
	// A list that does not name the task gets it added, not the whole list replaced.
	ctx, err = s.conversationTurnContext(withBoundTasks(context.Background(), []int64{taskID}), conv, gone)
	if err != nil {
		t.Fatal(err)
	}
	if bound := boundTasksFrom(ctx); !slices.Equal(bound, []int64{taskID, gone}) {
		t.Fatalf("deleted task missing from %v", bound)
	}
}

// The context of a follow-up turn must narrow the traffic tools on its own: a
// conversation on a session-level sandbox has no task in agent.RunInfo, so this
// list is the only thing standing between the model and the whole traffic store.
func TestConversationTurnContextNarrowsTrafficToolsOnItsOwn(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "narrowed", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	own, gone := strconv.FormatInt(taskID, 10), strconv.FormatInt(taskID+1_000_000, 10)
	if err := s.m.pg.SetConversationSandbox(conv.ID, "task", own); err != nil {
		t.Fatal(err)
	}
	row, err := s.m.pg.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation: %v", err)
	}
	followUp, err := s.conversationTurnContext(context.Background(), row, 0)
	if err != nil {
		t.Fatal(err)
	}
	deletedTask, err := s.conversationTurnContext(context.Background(), row, taskID+1_000_000)
	if err != nil {
		t.Fatal(err)
	}

	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	recordNetFlows(t, tr, own, gone, "other")
	tools := taskTrafficTools(tr.Tools(), func(int64) ([]string, error) {
		return []string{"shared.example"}, nil
	})
	tests := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{name: "follow-up turn of a task-bound conversation", ctx: followUp, want: "net-" + own},
		{name: "run for a deleted task", ctx: deletedTask, want: "net-" + gone},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := trafficToolNamed(t, tools, "traffic_search").Call(tt.ctx, json.RawMessage(`{"protocol":"tcp"}`), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := result.Flatten(); !strings.Contains(got, tt.want) || strings.Contains(got, "net-other") {
				t.Fatalf("turn context let the traffic tool read another task's rows: %s", got)
			}
		})
	}
}

// A trigger whose task row is gone runs without a profile; it is still a run
// for that task as far as traffic is concerned.
func TestConversationTurnContextKeepsTaskScopeWhenTaskRowIsGone(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	conv, err := s.m.pg.CreateConversation("reporter", "gone", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	gone := taskID + 1_000_000

	ctx, err := s.conversationTurnContext(context.Background(), conv, gone)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundTasksFrom(ctx); !slices.Equal(got, []int64{gone}) {
		t.Fatalf("turn for a deleted task is bound to %v, want task %d", got, gone)
	}
}

// The in-process registry is keyed by conversation: deleting a conversation,
// one at a time or in a batch, drops its entry and nothing else.
func TestDeletingAConversationForgetsItsBoundRun(t *testing.T) {
	s, _ := newRetestServer(t)
	pg := s.m.pg
	var ids []int64
	for _, name := range []string{"forget-one", "forget-a", "forget-b"} {
		c, err := pg.CreateConversation("chat", name, nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, c.ID)
		s.rememberBoundRun(c.ID, []int64{7, 8})
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM conversations WHERE id = ANY($1::bigint[])`, ids) })

	if w := retestRequest(s.pgDeleteConversation, http.MethodDelete, ids[0], ""); w.Code != http.StatusOK {
		t.Fatalf("delete one: code=%d body=%s", w.Code, w.Body)
	}
	if s.boundRunOf(ids[0]) != nil {
		t.Fatalf("deleted conversation %d is still remembered", ids[0])
	}
	if s.boundRunOf(ids[1]) == nil || s.boundRunOf(ids[2]) == nil {
		t.Fatal("deleting one conversation must not forget the others")
	}
	body := fmt.Sprintf(`{"ids":[%d,%d]}`, ids[1], ids[2])
	if w := retestRequest(s.pgDeleteConversationsBatch, http.MethodPost, 0, body); w.Code != http.StatusOK {
		t.Fatalf("delete batch: code=%d body=%s", w.Code, w.Body)
	}
	if s.boundRunOf(ids[1]) != nil || s.boundRunOf(ids[2]) != nil {
		t.Fatalf("deleted conversations are still remembered: %v %v", s.boundRunOf(ids[1]), s.boundRunOf(ids[2]))
	}
}

// A conversation started for one task (a retest, asset mapping, a single-fire
// trigger) names its task only in that first turn. The human follow-up turns
// must stay bound to it, and a follow-up itself (task 0) must not loosen that.
func TestTaskBoundConversationRunIsRememberedForFollowUpTurns(t *testing.T) {
	s, taskID, _ := testCaseServer(t)
	// An already cancelled context: every turn stops before it could reach an
	// agent, so only the synchronous start of the run is under test here.
	stopped, stop := context.WithCancel(context.Background())
	stop()
	s.ctx, s.chatBusy, s.chatCancel = stopped, map[string]bool{}, map[string]context.CancelCauseFunc{}
	conv, err := s.m.pg.CreateConversation("chat", "remembered run", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })
	start := func(taskID int64) {
		t.Helper()
		busyKey := s.convBusyKey(conv.ID)
		s.chatMu.Lock()
		s.chatBusy[busyKey] = true
		s.chatMu.Unlock()
		s.runConversation(conv, "hello", busyKey, taskID, "hello")
		waitRetestIdle(t, s)
	}

	start(taskID)
	if got := s.boundRunOf(conv.ID); !slices.Equal(got, []int64{taskID}) {
		t.Fatalf("run for task %d remembered as %v", taskID, got)
	}
	start(0)
	if got := s.boundRunOf(conv.ID); !slices.Equal(got, []int64{taskID}) {
		t.Fatalf("a follow-up must not loosen the binding, got %v", got)
	}
	ctx, err := s.conversationTurnContext(context.Background(), conv, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundTasksFrom(ctx); !slices.Equal(got, []int64{taskID}) {
		t.Fatalf("follow-up turn is bound to %v, want task %d", got, taskID)
	}
}

// The tasks a run was bound to are saved on the conversation row, so a follow-up
// turn still finds them after the process has restarted. A fresh Server stands in
// for the restart: its in-process registry is empty.
func TestBoundRunTasksSurviveARestart(t *testing.T) {
	s, taskA, _ := testCaseServer(t)
	pg := s.m.pg
	// Register every cleanup before the next statement can fail, so a failure
	// leaves nothing behind in the shared isolated database.
	var convIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id = ANY($1::bigint[])`, convIDs)
	})
	taskB, err := pg.CreateTask("case server b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(taskB.ID) })
	// The second task has no finding of its own: a session-level sandbox leaves no
	// task in the saved binding, so before the column existed this conversation
	// was a plain session for the follow-up turns.
	conv, err := pg.CreateConversation("worker", "merged trigger", nil)
	if err != nil {
		t.Fatal(err)
	}
	convIDs = append(convIDs, conv.ID)
	// An already cancelled context: the run stops before it could reach an agent,
	// so only the synchronous start of the run is under test here.
	stopped, stop := context.WithCancel(context.Background())
	stop()
	s.ctx, s.chatBusy, s.chatCancel = stopped, map[string]bool{}, map[string]context.CancelCauseFunc{}

	ctx, cancel := s.conversationSyncContext(conv.ID, s.convBusyKey(conv.ID),
		triggeredRun{taskID: taskA, taskIDs: []int64{taskA, taskB.ID}, multiTask: true}, nil)
	cancel(nil)
	if got := boundTasksFrom(ctx); !slices.Equal(got, []int64{taskA, taskB.ID}) {
		t.Fatalf("merged run context carries %v, want both tasks", got)
	}

	restarted := &Server{m: &Manager{pg: pg}}
	row, err := pg.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", conv.ID, err)
	}
	if restarted.boundRunOf(conv.ID) != nil {
		t.Fatal("a fresh server must not remember anything in process")
	}
	turn, err := restarted.conversationTurnContext(context.Background(), row, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundTasksFrom(turn); !slices.Equal(got, []int64{taskA, taskB.ID}) {
		t.Fatalf("after a restart the follow-up turn is bound to %v, want tasks %d and %d", got, taskA, taskB.ID)
	}

	// A single-task run is saved the same way: its task is only in the first
	// turn's argument, never in the saved sandbox binding of a session container.
	single, err := pg.CreateConversation("retester", "retest", nil)
	if err != nil {
		t.Fatal(err)
	}
	convIDs = append(convIDs, single.ID)
	busyKey := s.convBusyKey(single.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	s.chatMu.Unlock()
	s.runConversation(single, "hello", busyKey, taskB.ID, "hello")
	waitRetestIdle(t, s)

	row, err = pg.GetConversation(single.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", single.ID, err)
	}
	turn, err = restarted.conversationTurnContext(context.Background(), row, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := boundTasksFrom(turn); !slices.Equal(got, []int64{taskB.ID}) {
		t.Fatalf("after a restart the follow-up turn is bound to %v, want task %d", got, taskB.ID)
	}
}

// The saved list is what the runs of the conversation were bound to, and it
// stands on its own: the reports written in the conversation cannot widen it.
func TestSavedBoundTasksAreNotWidenedByReports(t *testing.T) {
	s, taskA, _ := testCaseServer(t)
	pg := s.m.pg
	// Register every cleanup before the next statement can fail, so a failure
	// leaves nothing behind in the shared isolated database.
	var convIDs []int64
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM conversations WHERE id = ANY($1::bigint[])`, convIDs)
	})
	taskB, err := pg.CreateTask("case server b", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM findings WHERE task_id=$1`, taskB.ID)
		_ = pg.DeleteTask(taskB.ID)
	})
	findingB, err := pg.AddFinding(taskB.ID, 0, "SQLi", "login", "high", "id param", "proof", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	conv, err := pg.CreateConversation("worker", "bound to A", nil)
	if err != nil {
		t.Fatal(err)
	}
	convIDs = append(convIDs, conv.ID)
	if err := pg.AddConversationBoundTasks(conv.ID, []int64{taskA}); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetFindingReportConversationID(findingB, conv.ID); err != nil {
		t.Fatal(err)
	}

	row, err := pg.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", conv.ID, err)
	}
	tasks, err := (&Server{m: &Manager{pg: pg}}).conversationBoundTasks(row)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tasks, []int64{taskA}) {
		t.Fatalf("bound tasks = %v, want only task %d (finding %d of task %d was reported here)", tasks, taskA, findingB, taskB.ID)
	}

	// The column has no foreign key and is written by plain SQL: a row that somehow
	// holds a non-positive id must still be read as "no task", not as a scope of
	// its own (task 0 would send the host lookup to a task that does not exist).
	if _, err := pg.Exec(`UPDATE conversations SET bound_task_ids = $2 WHERE id = $1`, conv.ID, []int64{taskA, 0, -7}); err != nil {
		t.Fatal(err)
	}
	row, err = pg.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", conv.ID, err)
	}
	tasks, err = (&Server{m: &Manager{pg: pg}}).conversationBoundTasks(row)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(tasks, []int64{taskA}) {
		t.Fatalf("bound tasks = %v, want only task %d after non-positive ids were stored beside it", tasks, taskA)
	}
}
