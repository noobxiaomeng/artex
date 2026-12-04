package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

func newAdmissionTestServer(m *Manager, available func(*Task) bool) *Server {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	e := NewEngine(m)
	planner, worker := new(agent.Planner), new(agent.Worker)
	e.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
		if available == nil || available(task) {
			return planner, worker
		}
		return nil, nil
	})
	return &Server{m: m, engine: e, ctx: ctx, chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}}
}

// newAdmissionTestServerLiveCtx 与 newAdmissionTestServer 相同，只是根上下文到用例结束才取消，
// 引擎本体换成空桩（不会有 Agent 调用）。
//
// 断言「超时协调器起了没有」的用例要它：协调器协程是在根上下文里跑的，根上下文一取消，它一被
// 调度就退出并摘掉自己的标记，主协程再去查标记就是竞态（GC 一抢占就输）。
func newAdmissionTestServerLiveCtx(t *testing.T, m *Manager) *Server {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := newAdmissionTestServer(m, nil)
	s.ctx = ctx
	s.engineRun = func(context.Context, *Task) {}
	return s
}

// restoreConcurrencySetting returns a func that puts the persisted concurrency
// cap back exactly where it was. "Never configured" is a distinct state from
// "configured as off": the application treats both as disabled (server/manager.go
// ConcurrencyLimit), but the shared isolation database should end a run with the
// two setting rows absent, exactly as it started, so no later test inherits rows
// it never wrote. The closure must be taken BEFORE the test changes the setting.
//
// 还原逐键按存在性处理，不走 SetConcurrency：那两个键可以只存在一个（历史遗留或手工
// 删过其中之一），而 SetConcurrency 总是同时写两个（server/manager.go:471-479），用它
// 还原会给原本不存在的键凭空留行。enable 的还原值也取原来的原始文本，而不是
// ConcurrencyLimit() 归一化后的 bool——归一化会把「存在但不是 "true"」（例如写坏的
// "1" / ""）洗成两条 DELETE 之外的"false" 行。
func restoreConcurrencySetting(t *testing.T, m *Manager) func() {
	t.Helper()
	oldOn, hadOn, err := m.pg.GetSetting(settingConcurrencyOn)
	if err != nil {
		t.Fatalf("read %s: %v", settingConcurrencyOn, err)
	}
	oldLimit, hadLimit, err := m.pg.GetSetting(settingConcurrencyLimit)
	if err != nil {
		t.Fatalf("read %s: %v", settingConcurrencyLimit, err)
	}
	return func() {
		for _, entry := range []struct {
			key   string
			value string
			had   bool
		}{
			{settingConcurrencyOn, oldOn, hadOn},
			{settingConcurrencyLimit, oldLimit, hadLimit},
		} {
			if entry.had {
				if err := m.pg.SetSetting(entry.key, entry.value); err != nil {
					t.Errorf("restore concurrency setting: %s: %v", entry.key, err)
				}
				continue
			}
			if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, entry.key); err != nil {
				t.Errorf("restore concurrency setting: delete %s: %v", entry.key, err)
			}
		}
	}
}

// TestRestoreConcurrencySettingRestoresPartialState 钉住还原的判别力：库里的两个并发键
// 可以只存在一个（例如历史遗留只写过 task_concurrency_limit，或有人手工 DELETE 过
// task_concurrency_enabled）。这种「混合态」下还原必须逐键按存在性处理——原来不存在的
// 键在还原后仍不存在。若还原退化成「SetConcurrency(enabled, limit)」（它总是同时写两个
// 键，server/manager.go:471-479），那个原本不存在的键就会凭空留行，下一个用例继承一份
// 自己没写过的设置。这条用例后半段就是这个场景的机器门。
func TestRestoreConcurrencySettingRestoresPartialState(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	keys := []string{settingConcurrencyOn, settingConcurrencyLimit}
	// 本用例要把两个键摆成自己需要的「混合态」，所以必须在动它们之前按存在性快照，
	// 结束时原样还回去（原来存在的写回旧值、原来不存在的 DELETE）——不能一律 DELETE，
	// 那会把库里原本就有的行也抹掉，等于换个方向污染共享隔离库。
	original := captureSettings(t, m.pg, keys...)
	t.Cleanup(func() { original.restore(t) })
	for _, key := range keys {
		if _, err := m.pg.Exec(`DELETE FROM settings WHERE key=$1`, key); err != nil {
			t.Fatalf("清理 %s: %v", key, err)
		}
	}

	// 起点：只存在 limit，enabled 不存在（混合态）。
	if err := m.pg.SetSetting(settingConcurrencyLimit, "7"); err != nil {
		t.Fatalf("造混合态（只写 limit）: %v", err)
	}
	restore := restoreConcurrencySetting(t, m)
	if _, had, err := m.pg.GetSetting(settingConcurrencyOn); err != nil || had {
		t.Fatalf("前置不成立：%s 应不存在，had=%v err=%v", settingConcurrencyOn, had, err)
	}
	// 用例把并发打开又写回（模拟被测用例的行为）。
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	restore()
	if _, had, err := m.pg.GetSetting(settingConcurrencyOn); err != nil || had {
		t.Fatalf("还原后 %s 又出现了：还原走了 SetConcurrency 而不是逐键按存在性处理，%s 被凭空留下",
			settingConcurrencyOn, settingConcurrencyOn)
	}
	if got, had, err := m.pg.GetSetting(settingConcurrencyLimit); err != nil || !had || got != "7" {
		t.Fatalf("还原后 %s=%q had=%v err=%v，want 原值 \"7\"", settingConcurrencyLimit, got, had, err)
	}
}

func TestAdmitAlreadyRunningTaskDoesNotQueueAfterLimitDecrease(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	running, err := m.CreateTask("already admitted", "accept follow-up", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := m.CreateTask("other admitted task", "occupy lowered limit", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(running.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
	}()

	s := newAdmissionTestServer(m, nil)
	// Simulate a task whose long-lived loops were admitted before the limit was
	// lowered. The other live task makes the current count exceed the new limit.
	s.engine.started.Store(running.ID, true)
	queued, err := s.admitTask(running, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if queued || running.Queued {
		t.Fatalf("already-running task was re-queued: queued=%v task=%+v", queued, running)
	}
}

func TestAdmissionDoesNotOverwriteConcurrentTerminalStatus(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("stale admission", "preserve terminal writer", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// Model an Engine terminal commit after admission captured its in-memory
	// snapshot but before the scheduler UPDATE. Direct DB use intentionally leaves
	// the live handle stale at its old status for this deterministic interleaving.
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	if err := m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	if _, err := s.admitTask(task, "resume"); err == nil {
		t.Fatal("stale admission overwrote a concurrent terminal transition")
	}
	stored, err := m.pg.GetTask(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.Status != "done" || stored.Queued || stored.Paused {
		t.Fatalf("terminal state changed by stale admission: %+v", stored)
	}
}

func TestAdmitKeepsQueuedBootstrapMode(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	holder, err := m.CreateTask("queue holder", "occupy slot", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	queuedTask, err := m.CreateTask("queued bootstrap", "must decompose goals", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(queuedTask.ID, DeleteTaskOptions{})
	}()
	if err := m.EnqueueTask(queuedTask.ID, "bootstrap"); err != nil {
		t.Fatal(err)
	}
	firstQueuedAt := queuedTask.QueuedAt

	s := newAdmissionTestServer(m, nil)
	queued, err := s.admitTask(queuedTask, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || queuedTask.QueueMode != "bootstrap" || queuedTask.QueuedAt != firstQueuedAt {
		t.Fatalf("re-admission changed bootstrap FIFO state: queued=%v task=%+v", queued, queuedTask)
	}
}

func TestTerminalTaskQueuedByAdmissionKeepsExecutionBarrier(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("terminal follow-up", "must wait", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "follow-up"}, 10, nil, "human")
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	queued, err := s.admitTask(task, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || !task.Queued || task.Status != "running" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("queued terminal admission lost gate: queued=%v task=%+v enginePaused=%v", queued, task, s.engine.IsPaused(task.ID))
	}
	if execCtx := s.engine.execContextFor(context.Background(), task.ID); execCtx.Err() == nil {
		t.Fatal("queued terminal task received a live execution context")
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "open" {
		t.Fatalf("queued intent changed before admission: node=%+v err=%v", node, err)
	}
}

func TestTimedOutTaskRevivalResetsClockAndSettlingAcrossFIFO(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	holder, err := m.CreateTask("timeout revival holder", "occupy slot", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("timed out follow-up", "run with a fresh clock", nil, 120, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatal(err)
	}
	oldClock := task.lifecycleSnapshot()
	if oldClock.FirstRunAt == 0 || oldClock.DeadlineAt == 0 {
		t.Fatalf("test setup did not stamp the original clock: %+v", oldClock)
	}
	if err := m.SetTaskStatus(task.ID, "timeout"); err != nil {
		t.Fatal(err)
	}

	// 放行时协调器用服务根上下文起协程：根上下文活着，它才停在轮询里、标记才留得住
	// （见 newAdmissionTestServerLiveCtx）。引擎本体是空桩，不会有 Agent 调用来抢这些断言。
	s := newAdmissionTestServerLiveCtx(t, m)
	s.engine.settling.Store(task.ID, true)
	s.engine.deadline.Store(task.ID, oldClock.DeadlineAt)
	s.engine.stamped.Store(task.ID, true)
	s.engine.coordStarted.Store(task.ID, true)

	queued, err := s.admitTask(task, "resume")
	if err != nil {
		t.Fatal(err)
	}
	queuedState := task.lifecycleSnapshot()
	if !queued || !queuedState.Queued || queuedState.Status != "running" ||
		queuedState.FirstRunAt != 0 || queuedState.DeadlineAt != 0 {
		t.Fatalf("timed-out task was not reset before FIFO wait: queued=%v state=%+v", queued, queuedState)
	}
	if s.engine.isSettling(task.ID) {
		t.Fatal("timed-out task retained the old settling gate while queued")
	}
	if _, ok := s.engine.deadline.Load(task.ID); ok {
		t.Fatal("timed-out task retained the old in-memory deadline")
	}
	if _, ok := s.engine.stamped.Load(task.ID); ok {
		t.Fatal("timed-out task retained the old first-run stamp")
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || stored.TimeoutSeconds != 120 || stored.FirstRunAt != nil || stored.DeadlineAt != nil {
		t.Fatalf("persisted timeout revival clock/config mismatch: %+v", stored)
	}

	// Release the only slot and promote the revived task. The engine itself is
	// stubbed out, so no real Agent call races these state assertions.
	s.engine.Pause(holder.ID, agent.AbortPausedByUser)
	if err := m.ApplyTaskPause(holder.ID); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	runningState := task.lifecycleSnapshot()
	if runningState.Queued || runningState.Paused || s.engine.IsPaused(task.ID) || s.engine.isSettling(task.ID) {
		t.Fatalf("revived task did not leave FIFO ready to execute: state=%+v enginePaused=%v settling=%v",
			runningState, s.engine.IsPaused(task.ID), s.engine.isSettling(task.ID))
	}
	if execCtx := s.engine.execContextFor(context.Background(), task.ID); execCtx.Err() != nil {
		t.Fatalf("revived task did not receive a live execution context: %v", context.Cause(execCtx))
	}
	if _, ok := s.engine.coordStarted.Load(task.ID); !ok {
		t.Fatal("revived timeout task did not start a fresh deadline coordinator")
	}
}

func TestQueuedTaskCanPauseAndResumeAtFIFOTail(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTask("pause queued", "resume later", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	s := newAdmissionTestServer(m, nil)
	if err := m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(task.ID, agent.AbortPausedByUser)

	first, err := s.applyTaskControl(task, "resume")
	if err != nil || !first.Queued || task.QueuedAt == 0 {
		t.Fatalf("first resume: result=%+v task=%+v err=%v", first, task, err)
	}
	firstQueuedAt := task.QueuedAt
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	if !task.Paused || task.Queued || task.QueuedAt != 0 {
		t.Fatalf("pause did not leave queue: %+v", task)
	}
	time.Sleep(2 * time.Millisecond)
	second, err := s.applyTaskControl(task, "resume")
	if err != nil || !second.Queued {
		t.Fatalf("second resume: result=%+v task=%+v err=%v", second, task, err)
	}
	if task.QueuedAt <= firstQueuedAt {
		t.Fatalf("resumed task did not move to FIFO tail: first=%d second=%d", firstQueuedAt, task.QueuedAt)
	}
}

func TestReadyFIFOIsAdmittedBeforeNewTask(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 2); err != nil {
		t.Fatal(err)
	}

	holder, err := m.CreateTask("slot holder", "hold", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	older, err := m.CreateTask("older queued", "first", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	incoming, err := m.CreateTask("new admission", "second", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(holder.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(older.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(incoming.ID, DeleteTaskOptions{})
	}()
	s := newAdmissionTestServer(m, nil)
	if err := m.EnqueueTask(older.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(older.ID, agent.AbortPausedByOrchestrator)

	queued, err := s.admitTask(incoming, "resume")
	if err != nil {
		t.Fatal(err)
	}
	if !queued || !incoming.Queued || incoming.QueuedAt <= older.QueuedAt {
		t.Fatalf("new task bypassed ready FIFO: queued=%v older=%+v incoming=%+v", queued, older, incoming)
	}
	s.reconcileConcurrency()
	if older.Queued || !incoming.Queued {
		t.Fatalf("FIFO promotion order wrong: older=%+v incoming=%+v", older, incoming)
	}
}

func TestUnavailableTaskReleasesSlotForReadyQueue(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	unavailable, err := m.CreateTask("unavailable llm", "park", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ready, err := m.CreateTask("ready queued", "run", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(unavailable.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(ready.ID, DeleteTaskOptions{})
	}()
	s := newAdmissionTestServer(m, func(task *Task) bool { return task.ID != unavailable.ID })
	s.engine.started.Store(unavailable.ID, true)
	if err := m.EnqueueTask(ready.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(ready.ID, agent.AbortPausedByOrchestrator)

	s.reconcileConcurrency()
	if !unavailable.Queued || !s.engine.IsPaused(unavailable.ID) {
		t.Fatalf("unavailable task still occupies slot: %+v", unavailable)
	}
	if ready.Queued || s.engine.IsPaused(ready.ID) {
		t.Fatalf("ready task was not promoted: %+v", ready)
	}
}

func TestUnavailableTaskWaitsForActiveLLMCallBeforeParking(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}

	active, err := m.CreateTask("active profile edit", "finish current call", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	waiting, err := m.CreateTask("waiting task", "respect active call", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(active.ID, DeleteTaskOptions{})
		_, _ = m.DeleteTask(waiting.ID, DeleteTaskOptions{})
	}()

	available := map[string]bool{active.ID: true, waiting.ID: true}
	s := newAdmissionTestServer(m, func(task *Task) bool { return available[task.ID] })
	s.engine.started.Store(active.ID, true)
	if err := m.EnqueueTask(waiting.ID, "resume"); err != nil {
		t.Fatal(err)
	}
	s.engine.Pause(waiting.ID, agent.AbortPausedByOrchestrator)

	// Model a manual chain edit that makes the task's next-call resolution
	// unavailable while its old provider is still serving the current call.
	s.engine.BeginLLMCall(active.ID)
	available[active.ID] = false
	s.reconcileConcurrency()
	if active.Queued || s.engine.IsPaused(active.ID) {
		t.Fatalf("active LLM call was cancelled/parked after profile edit: %+v", active)
	}
	if !waiting.Queued {
		t.Fatalf("waiting task bypassed active provider call: %+v", waiting)
	}

	s.engine.EndLLMCall(active.ID)
	s.reconcileConcurrency()
	if !active.Queued || !s.engine.IsPaused(active.ID) {
		t.Fatalf("unavailable task was not parked after its call ended: %+v", active)
	}
	if waiting.Queued || s.engine.IsPaused(waiting.ID) {
		t.Fatalf("ready FIFO task was not admitted after active call ended: %+v", waiting)
	}
}

func TestRerunAdmissionFailureRestoresIntentState(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("failed rerun admission", "restore intent", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, taskID)
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
	}()
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "retry"}, 1, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetIntentBlockedReason(intentID, "network_unavailable"); err != nil {
		t.Fatal(err)
	}
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, taskID); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/1/intents/1/rerun", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("iid", fmt.Sprintf("%d", intentID))
	rec := httptest.NewRecorder()
	s.rerunIntent(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	node, err := task.Store.GetNode(intentID)
	if err != nil || node == nil || node.State != "blocked" || node.BlockedReason != "network_unavailable" {
		t.Fatalf("rerun rollback: node=%+v err=%v", node, err)
	}
}

func TestTaskLLMResolutionRejectsInvalidExplicitProfile(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	profileID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name:   fmt.Sprintf("invalid-resolution-%d", time.Now().UnixNano()),
		Format: "openai",
		Model:  "invalid-model",
		APIKey: "test-key",
		Proxy:  "invalid-proxy-without-scheme",
	})
	if err != nil {
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("invalid resolution", "report unavailable", db.TaskCreateOptions{
		LLMProfileIDs: []int64{profileID},
	})
	if err != nil {
		_ = m.pg.DeleteProfile(profileID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.pg.DeleteProfile(profileID)
	}()

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	got, err := s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if got.Available || got.Source != "task_chain" || got.ProfileID == nil || *got.ProfileID != profileID {
		t.Fatalf("resolution=%+v, want unavailable explicit task profile", got)
	}
}

// An Agent binding outranks the task's LLM chain; roles left unbound keep using
// the chain, so binding one role does not move the others off it.
func TestTaskLLMResolutionPrefersAgentBindingOverTaskChain(t *testing.T) {
	m := newTestManager(t, t.TempDir())

	stamp := time.Now().UnixNano()
	boundID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("bound-resolution-%d", stamp), Format: "openai",
		Model: "bound-model", APIKey: "test-key",
	})
	if err != nil {
		t.Fatal(err)
	}
	chainID, err := m.pg.SaveProfile(&db.LLMProfile{
		Name: fmt.Sprintf("chain-resolution-%d", stamp), Format: "openai",
		Model: "chain-model", APIKey: "test-key",
	})
	if err != nil {
		_ = m.pg.DeleteProfile(boundID)
		t.Fatal(err)
	}
	task, err := m.CreateTaskWithOptions("binding precedence", "prefer the bound profile", db.TaskCreateOptions{
		LLMProfileIDs: []int64{chainID},
	})
	if err != nil {
		_ = m.pg.DeleteProfile(boundID)
		_ = m.pg.DeleteProfile(chainID)
		t.Fatal(err)
	}
	defer func() {
		_, _ = m.DeleteTask(task.ID, DeleteTaskOptions{})
		_ = m.pg.SetAgentLLMProfile("worker", nil)
		_ = m.pg.DeleteProfile(boundID)
		_ = m.pg.DeleteProfile(chainID)
	}()

	s := &Server{m: m, provByProfile: map[int64]*provEntry{}}
	got, err := s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "task_chain" || got.Model != "chain-model" {
		t.Fatalf("resolution=%+v, want the task chain while no binding exists", got)
	}

	if err := m.pg.SetAgentLLMProfile("worker", &boundID); err != nil {
		t.Fatal(err)
	}
	got, err = s.resolveTaskRoleLLM(task, "worker")
	if err != nil {
		t.Fatal(err)
	}
	if !got.Available || got.Source != "agent_binding" || got.Model != "bound-model" {
		t.Fatalf("resolution=%+v, want the agent binding to outrank the task chain", got)
	}

	got, err = s.resolveTaskRoleLLM(task, "planner")
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != "task_chain" || got.Model != "chain-model" {
		t.Fatalf("resolution=%+v, want an unbound role to keep using the task chain", got)
	}
}

func TestTaskLLMResolutionReportsDatabaseFailure(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("resolution storage failure", "return server error", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/1/llm/resolution", nil)
	req.SetPathValue("id", task.ID)
	rec := httptest.NewRecorder()
	s.taskLLMResolutionHandler(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestTokenStatsWithoutTaskReturnsStableShape(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{}}}
	req := httptest.NewRequest(http.MethodGet, "/api/exploration/tokens?task=missing", nil)
	rec := httptest.NewRecorder()
	s.tokenStats(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		Workers  []db.TokenUsage        `json:"workers"`
		Sessions []db.SessionTokenUsage `json:"sessions"`
		Total    TokenTotalDTO          `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Workers == nil || payload.Sessions == nil {
		t.Fatalf("empty collections must serialize as arrays: %s", rec.Body.String())
	}
}

func TestBatchControlLimitCountsDeduplicatedIDs(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	s := newAdmissionTestServer(m, nil)

	request := func(handler http.HandlerFunc, path string, pathValues map[string]string, payload any) *httptest.ResponseRecorder {
		body, marshalErr := json.Marshal(payload)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
		for key, value := range pathValues {
			req.SetPathValue(key, value)
		}
		rec := httptest.NewRecorder()
		handler(rec, req)
		return rec
	}
	rec := request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": []string{" 0009223372036854775807 ", "9223372036854775807", " bad-id ", "bad-id"},
		"action":   "pause",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("normalized task ids status=%d body=%s", rec.Code, rec.Body.String())
	}
	var normalizedPayload struct {
		Items []batchControlItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &normalizedPayload); err != nil {
		t.Fatal(err)
	}
	if len(normalizedPayload.Items) != 2 || normalizedPayload.Items[0].ID != "9223372036854775807" ||
		normalizedPayload.Items[1].ID != "bad-id" || normalizedPayload.Items[1].Error != "bad task id" {
		t.Fatalf("normalized task response=%+v", normalizedPayload.Items)
	}

	repeatedTasks := make([]string, maxBatchControlIDs+1)
	for i := range repeatedTasks {
		repeatedTasks[i] = "missing"
	}
	rec = request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": repeatedTasks,
		"action":   "pause",
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("deduplicated task ids status=%d body=%s", rec.Code, rec.Body.String())
	}
	var taskPayload struct {
		Items []batchControlItem `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &taskPayload); err != nil {
		t.Fatal(err)
	}
	if len(taskPayload.Items) != 1 || taskPayload.Items[0].ID != "missing" {
		t.Fatalf("deduplicated task response=%+v", taskPayload.Items)
	}

	uniqueTasks := make([]string, maxBatchControlIDs+1)
	for i := range uniqueTasks {
		uniqueTasks[i] = fmt.Sprintf("missing-%d", i)
	}
	rec = request(s.controlTasksBatch, "/api/tasks/control/batch", nil, map[string]any{
		"task_ids": uniqueTasks,
		"action":   "pause",
	})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unique task ids status=%d body=%s", rec.Code, rec.Body.String())
	}

}

func TestPauseTaskToolPersistsAndDequeuesTask(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("orchestrated pause", "persist queued pause", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if err := m.EnqueueTask(task.ID, "bootstrap"); err != nil {
		t.Fatal(err)
	}

	s := newAdmissionTestServer(m, nil)
	s.engine.Pause(task.ID, agent.Causef("queued_for_admission", "queued", "test queue barrier"))
	input, err := json.Marshal(map[string]string{"task_id": task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.toolPauseTask().Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	if !task.Paused || task.Queued || task.QueueMode != "bootstrap" || !s.engine.IsPaused(task.ID) {
		t.Fatalf("tool pause did not persist/dequeue task: %+v enginePaused=%v", task, s.engine.IsPaused(task.ID))
	}
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil || !stored.Paused || stored.Queued {
		t.Fatalf("stored task=%+v, want paused and dequeued", stored)
	}
}

func TestPauseTaskToolUsesOrchestratorCancellationCause(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("orchestrated pause cause", "keep audit reason", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	s := newAdmissionTestServer(m, nil)
	execCtx := s.engine.execContextFor(context.Background(), task.ID)
	input, err := json.Marshal(map[string]string{"task_id": task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.toolPauseTask().Call(context.Background(), input, nil); err != nil {
		t.Fatal(err)
	}
	if code, _, _, ok := agent.AbortReason(execCtx); !ok || code != "paused_by_orchestrator" {
		t.Fatalf("pause_task cancellation code=%q ok=%v, want paused_by_orchestrator", code, ok)
	}
}

// TestTaskLLMResolutionNilDatabaseDoesNotPanic 钉住 2026-11-29 安全复核的建议：离屏构造的
// Server（数据库连接为 nil）走到档位前置判时不能空指针崩溃，应与既有路径一致回 500。
func TestTaskLLMResolutionNilDatabaseDoesNotPanic(t *testing.T) {
	s := &Server{m: &Manager{tasks: map[string]*Task{"1": {ID: "1"}}}}
	req := httptest.NewRequest(http.MethodGet, "/api/tasks/1/llm/resolution", nil)
	req.SetPathValue("id", "1")
	rec := httptest.NewRecorder()
	s.taskLLMResolutionHandler(rec, req)
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
}
