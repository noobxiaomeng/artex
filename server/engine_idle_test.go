package server

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 规划轮「有没有状态变化」只看它调了什么工具：派意图、判目标、收束、改目标 / 约束、给提示、
// 停掉或纠偏在跑的意图算；只读图、看轨迹的不算。
func TestIsPlannerStateChange(t *testing.T) {
	yes := []string{"add_intent", "prove_goal", "goal_met", "conclude_no_high_impact", "set_goals",
		"set_constraints", "add_hint", "add_task_hint", "kill_work", "steer_work"}
	no := []string{"node_detail", "list_facts", "list_findings", "graph_overview", "get_worker_trace",
		"search_all_worker_traces", "list_assets", "Bash", "TodoWrite", "record_fact", ""}
	for _, name := range yes {
		if !isPlannerStateChange(name) {
			t.Errorf("%q 应算状态变化", name)
		}
	}
	for _, name := range no {
		if isPlannerStateChange(name) {
			t.Errorf("%q 不该算状态变化", name)
		}
	}
}

func TestPlannerEmptyRounds(t *testing.T) {
	t.Run("连续空轮累加，有一轮有产出就清零", func(t *testing.T) {
		e := &Engine{}
		if got := e.notePlannerRound("t1", false); got != 1 {
			t.Fatalf("第 1 轮空转后 = %d，期望 1", got)
		}
		if got := e.notePlannerRound("t1", false); got != 2 {
			t.Fatalf("第 2 轮空转后 = %d，期望 2", got)
		}
		if got := e.notePlannerRound("t1", true); got != 0 {
			t.Fatalf("有一轮有产出后 = %d，期望 0", got)
		}
		if got := e.plannerEmptyRounds("t1"); got != 0 {
			t.Fatalf("清零后读到 %d", got)
		}
	})
	t.Run("没记录过的任务从 0 起算，任务之间互不影响", func(t *testing.T) {
		e := &Engine{}
		if got := e.plannerEmptyRounds("t9"); got != 0 {
			t.Fatalf("没记录过 = %d，期望 0", got)
		}
		e.notePlannerRound("t1", false)
		if got := e.plannerEmptyRounds("t2"); got != 0 {
			t.Fatalf("t2 不该被 t1 影响，读到 %d", got)
		}
	})
	t.Run("人工动了任务（续跑）就清零", func(t *testing.T) {
		e := &Engine{}
		e.notePlannerRound("t1", false)
		e.notePlannerRound("t1", false)
		e.clearPlannerEmpty("t1")
		if got := e.plannerEmptyRounds("t1"); got != 0 {
			t.Fatalf("清零后读到 %d", got)
		}
	})
}

// 设置 idle_stop_rounds（worker 连续多少次工具调用没写回就收场，0 = 关）与 idle_stop_seconds
// （任务连续多久没写回就自动收尾，0 = 关）：未设置回显默认值；PUT 越界或不是整数一律 400 且不落库；
// wireTools 把读取器接到 agent 上，改完下一次读就是新值。
func TestIdleStopSettings(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	clampRestoreBoundary(t, m)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	for _, key := range []string{settingIdleStopRounds, settingIdleStopSeconds} {
		if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", key); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec("DELETE FROM settings WHERE key IN ($1,$2)", settingIdleStopRounds, settingIdleStopSeconds)
	})

	get := func(t *testing.T) (float64, float64) {
		t.Helper()
		res := httptest.NewRecorder()
		s.getSettings(res, httptest.NewRequest(http.MethodGet, "/api/settings", nil))
		var payload map[string]any
		if err := json.Unmarshal(res.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		rounds, okR := payload["idle_stop_rounds"].(float64)
		seconds, okS := payload["idle_stop_seconds"].(float64)
		if !okR || !okS {
			t.Fatalf("GET /api/settings 缺少数字形式的 idle_stop_*：rounds=%#v seconds=%#v",
				payload["idle_stop_rounds"], payload["idle_stop_seconds"])
		}
		return rounds, seconds
	}
	put := func(body string) int {
		res := httptest.NewRecorder()
		s.putSettings(res, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(body)))
		return res.Code
	}

	rounds, seconds := get(t)
	if rounds != 5 || seconds != 10800 {
		t.Fatalf("未设置时应回显默认 5 / 10800，实际 %v / %v", rounds, seconds)
	}
	// 轮数取一个不等于默认值的数，存进去的和默认的才分得开。
	if code := put(`{"idle_stop_rounds":7,"idle_stop_seconds":3600}`); code != http.StatusOK {
		t.Fatalf("PUT 7 / 3600 status=%d", code)
	}
	if rounds, seconds = get(t); rounds != 7 || seconds != 3600 {
		t.Fatalf("PUT 后回显 %v / %v，期望 7 / 3600", rounds, seconds)
	}
	if code := put(`{"idle_stop_rounds":0,"idle_stop_seconds":0}`); code != http.StatusOK {
		t.Fatalf("PUT 0 / 0 status=%d", code)
	}
	for _, bad := range []string{
		`{"idle_stop_rounds":-1}`, `{"idle_stop_rounds":101}`, `{"idle_stop_rounds":1.5}`, `{"idle_stop_rounds":"3"}`,
		`{"idle_stop_seconds":10}`, `{"idle_stop_seconds":-60}`, `{"idle_stop_seconds":315360001}`, `{"idle_stop_seconds":"2h"}`,
	} {
		if code := put(bad); code != http.StatusBadRequest {
			t.Fatalf("PUT %s status=%d, want 400", bad, code)
		}
	}
	if rounds, seconds = get(t); rounds != 0 || seconds != 0 {
		t.Fatalf("非法值不该落库，应仍是上一次存的 0 / 0，实际 %v / %v", rounds, seconds)
	}

	// 接线：wireTools 之后 agent 读到的就是库里的轮数；改设置、删设置都即时反映。起跑宽限是固定值。
	old := agent.IdleStopConfigFn
	t.Cleanup(func() { agent.IdleStopConfigFn = old })
	t.Cleanup(func() { agent.ToolResolve = nil })
	wireTools(m.pg, nil)
	if agent.IdleStopConfigFn == nil {
		t.Fatal("wireTools 没有接上空转止损配置的读取器")
	}
	if got := agent.IdleStopConfigFn(); got.Rounds != 0 || got.StartGrace != 5*time.Minute {
		t.Fatalf("库里的轮数是 0，读到 %+v", got)
	}
	if code := put(`{"idle_stop_rounds":7}`); code != http.StatusOK {
		t.Fatalf("PUT 7 status=%d", code)
	}
	if got := agent.IdleStopConfigFn(); got.Rounds != 7 {
		t.Fatalf("改成 7 后仍读到 %+v", got)
	}
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingIdleStopRounds); err != nil {
		t.Fatal(err)
	}
	if got := agent.IdleStopConfigFn(); got.Rounds != defaultIdleStopRounds {
		t.Fatalf("删掉设置后应回落默认 %d，读到 %+v", defaultIdleStopRounds, got)
	}

	// 库里被直接写坏的值（绕过接口）：轮数负数当关、不是整数回落默认；秒数太小的抬到下限。
	for value, want := range map[string]int{"-1": 0, "abc": defaultIdleStopRounds, "": defaultIdleStopRounds} {
		if err := m.pg.SetSetting(settingIdleStopRounds, value); err != nil {
			t.Fatal(err)
		}
		if got := agent.IdleStopConfigFn().Rounds; got != want {
			t.Fatalf("库里写着 %q 时读到 %d，期望 %d", value, got, want)
		}
	}
	for value, want := range map[string]int{"10": minIdleStopSeconds, "abc": defaultIdleStopSeconds, "-1": 0, "999999999999": maxIdleStopSeconds} {
		if err := m.pg.SetSetting(settingIdleStopSeconds, value); err != nil {
			t.Fatal(err)
		}
		if got := idleStopSecondsSetting(m.pg); got != want {
			t.Fatalf("库里写着 %q 时读到 %d，期望 %d", value, got, want)
		}
	}
}

// ---- 任务级：写回时钟落库、空转判定与收尾 ----

// idleClockRow 是任务行上与空转止损有关的列。
type idleClockRow struct {
	since      *time.Time
	stopReason string
}

func idleClockOf(t *testing.T, m *Manager, id int64) idleClockRow {
	t.Helper()
	var row idleClockRow
	err := m.pg.QueryRow(`SELECT idle_since, stop_reason FROM tasks WHERE id=$1`, id).Scan(&row.since, &row.stopReason)
	if err != nil {
		t.Fatalf("读任务 %d 的空转计时候: %v", id, err)
	}
	return row
}

func setIdleSince(t *testing.T, m *Manager, id int64, ago time.Duration) {
	t.Helper()
	if _, err := m.pg.Exec(`UPDATE tasks SET idle_since = clock_timestamp() - make_interval(secs => $2) WHERE id=$1`, id, ago.Seconds()); err != nil {
		t.Fatal(err)
	}
}

func idleActivities(t *testing.T, m *Manager, explorationID int64) []string {
	t.Helper()
	rows, err := m.pg.Query(`SELECT summary FROM activity WHERE exploration_id=$1 AND worker='system' AND kind='text' AND summary LIKE '空转止损：%'`, explorationID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var summary string
		if err := rows.Scan(&summary); err != nil {
			t.Fatal(err)
		}
		out = append(out, summary)
	}
	return out
}

// newIdleTask 建一个 running 的任务，并把任务级空转止损设成 1 小时。
func newIdleTask(t *testing.T, name string) (*Manager, *Task, int64) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	oldPools, poolsSet, err := m.pg.GetSetting(settingWorkerPools)
	if err != nil {
		t.Fatal(err)
	}
	oldWorkers, workersSet, err := m.pg.GetSetting(settingWorkers)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.pg.Exec("DELETE FROM settings WHERE key=$1", settingWorkerPools); err != nil {
		t.Fatal(err)
	}
	if err := m.SetWorkers(1); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for key, saved := range map[string]struct {
			value string
			set   bool
		}{settingWorkerPools: {oldPools, poolsSet}, settingWorkers: {oldWorkers, workersSet}} {
			if saved.set {
				_ = m.pg.SetSetting(key, saved.value)
			} else {
				_, _ = m.pg.Exec("DELETE FROM settings WHERE key=$1", key)
			}
		}
	})
	task, err := m.CreateTaskWithOptions(name, "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	if err := m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetSetting(settingIdleStopSeconds, "3600"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingIdleStopSeconds) })
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return m, task, id
}

// waitTaskStatus 等任务进入指定状态（最多 15 秒），到了返回 true。
func waitTaskStatus(m *Manager, taskID, status string) bool {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if m.TaskStatus(taskID) == status {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return m.TaskStatus(taskID) == status
}

func TestNeedsSettleCoordinator(t *testing.T) {
	for _, tc := range []struct {
		name   string
		task   *Task
		wantCo bool
	}{
		{"普通任务：不需要", &Task{ID: "1", Status: "running"}, false},
		{"无成果检查点还没做：需要", &Task{ID: "1", Status: "running", NoResultSeconds: 60}, true},
		{"无成果判定该停、收尾没做完：需要", &Task{ID: "1", Status: "running", NoResultSeconds: 60, StopReason: db.StopReasonNoResult}, true},
		{"无成果检查点已通过：不需要", &Task{ID: "1", Status: "running", NoResultSeconds: 60, NoResultCheckedAt: 1}, false},
		{"空转判定该停、收尾没做完：需要", &Task{ID: "1", Status: "running", StopReason: db.StopReasonIdle}, true},
		{"空转收尾已完成（终态）：不需要", &Task{ID: "1", Status: "timeout", StopReason: db.StopReasonIdle}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := needsSettleCoordinator(tc.task); got != tc.wantCo {
				t.Fatalf("needsSettleCoordinator = %v, want %v", got, tc.wantCo)
			}
		})
	}
}

// 写回时钟：agent 报「任务刚有写回」→ 任务行的计时起点盖成现在。同一任务 30 秒内只落库一次；
// 任务号为 0 的通知（没有任务上下文的 ToolSet）不落库。
func TestWriteBackClockStampsTaskRow(t *testing.T) {
	m, _, id := newIdleTask(t, "write clock")
	wireWriteBackClock(m.pg)
	old := agent.WriteBackNoted
	t.Cleanup(func() { agent.WriteBackNoted = old })
	setIdleSince(t, m, id, 3*time.Hour)

	agent.WriteBackNoted(0)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) < 2*time.Hour {
		t.Fatal("任务号 0 的通知不该动任务行")
	}
	agent.WriteBackNoted(id)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) > time.Minute {
		t.Fatal("写回通知没把计时起点盖成现在")
	}
	// 节流：30 秒内同一任务再来一次通知，不再落库。
	setIdleSince(t, m, id, 3*time.Hour)
	agent.WriteBackNoted(id)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) < 2*time.Hour {
		t.Fatal("30 秒内同一任务的第二次通知不该再落库")
	}
	// 节流按任务算：别的任务照常落库。
	other, err := m.CreateTaskWithOptions("other", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	otherID, _ := strconv.ParseInt(other.ID, 10, 64)
	agent.WriteBackNoted(otherID)
	if row := idleClockOf(t, m, otherID); row.since == nil || time.Since(*row.since) > time.Minute {
		t.Fatal("别的任务的写回通知被节流挡掉了")
	}
}

// 模型调用失败也把计时起点盖成现在（「想不了」不算「没想法」）；60 秒内同一任务只落库一次。
func TestNoteTaskLLMFailureStampsClock(t *testing.T) {
	m, task, id := newIdleTask(t, "llm failure clock")
	e := NewEngine(m)
	setIdleSince(t, m, id, 3*time.Hour)
	e.noteTaskLLMFailure(task.ID)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) > time.Minute {
		t.Fatal("模型调用失败没把计时起点盖成现在")
	}
	setIdleSince(t, m, id, 3*time.Hour)
	e.noteTaskLLMFailure(task.ID)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) < 2*time.Hour {
		t.Fatal("60 秒内同一任务的第二次失败不该再落库")
	}
}

// 盖章带超时：盖章同步走在写回工具的执行路径上，库卡住时不能把工具的结果一起拖住——超时到了就不盖，
// 计时起点原样留着，下一次活动再试（阶段 4 收尾审查 S-01）。人工续跑的盖章与模型失败的盖章走同一个上限。
func TestIdleClockStampIsBoundedByTimeout(t *testing.T) {
	m, task, id := newIdleTask(t, "idle stamp timeout")
	e := NewEngine(m)
	t.Cleanup(func() { idleStampTimeout = 5 * time.Second })
	setIdleSince(t, m, id, 3*time.Hour)

	// 时限给负数：ctx 一建出来就已过期，查询在取连接之前就返回。不能用「很小的正数」——定时器与查询谁先
	// 完成没有保证，查询发出去之后才超时的话 UPDATE 已经落库（全量闸门里偶发过一次）。
	idleStampTimeout = -time.Second
	e.resetIdleClock(task.ID)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) < 2*time.Hour {
		t.Fatal("超时到了就不该盖章：计时起点应原样留着（3 小时前）")
	}
	e.noteTaskLLMFailure(task.ID)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) < 2*time.Hour {
		t.Fatal("模型失败的盖章同样受超时约束")
	}

	idleStampTimeout = 5 * time.Second
	e.resetIdleClock(task.ID)
	if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) > time.Minute {
		t.Fatal("时限正常时照常盖成现在")
	}
}

// claimIdleSettle 是每轮规划开头的一次判定：没到时长不打扰规划；到了就把 stop_reason 落成 idle、
// 留一条活动，并由协调器把收尾时序做完（终局判定没过 → timeout + idle）。
func TestClaimIdleSettle(t *testing.T) {
	t.Run("关着（0 秒）：计时再久也不收尾", func(t *testing.T) {
		m, task, id := newIdleTask(t, "idle off")
		if err := m.pg.SetSetting(settingIdleStopSeconds, "0"); err != nil {
			t.Fatal(err)
		}
		setIdleSince(t, m, id, 3*time.Hour)
		e := NewEngine(m)
		if e.claimIdleSettle(t.Context(), task) {
			t.Fatal("关着时不该拦下规划")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("关着时却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("计时起点为空：盖成现在，本轮规划照常", func(t *testing.T) {
		m, task, id := newIdleTask(t, "idle seed")
		e := NewEngine(m)
		if e.claimIdleSettle(t.Context(), task) {
			t.Fatal("还没开始计时不该拦下规划")
		}
		if row := idleClockOf(t, m, id); row.since == nil || row.stopReason != "" {
			t.Fatalf("应已开始计时且没落 stop_reason，实际 %+v", row)
		}
	})
	t.Run("没到时长：不收尾", func(t *testing.T) {
		m, task, id := newIdleTask(t, "idle short")
		setIdleSince(t, m, id, 30*time.Minute)
		e := NewEngine(m)
		if e.claimIdleSettle(t.Context(), task) {
			t.Fatal("没到时长不该拦下规划")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("没到时长却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("到了时长：落 stop_reason、留一条活动，协调器把收尾做完", func(t *testing.T) {
		m, task, id := newIdleTask(t, "idle due")
		setIdleSince(t, m, id, 3*time.Hour)
		e := NewEngine(m)
		provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
		planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if !e.claimIdleSettle(ctx, task) {
			t.Fatal("到了时长应拦下本轮规划")
		}
		if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonIdle || state.Status != "running" {
			t.Fatalf("判定之后内存态 stop_reason = %q status = %q", state.StopReason, state.Status)
		}
		if row := idleClockOf(t, m, id); row.stopReason != db.StopReasonIdle {
			t.Fatalf("库里的 stop_reason = %q，期望 %q", row.stopReason, db.StopReasonIdle)
		}
		if notes := idleActivities(t, m, task.ExpID); len(notes) != 1 || !strings.Contains(notes[0], "没有任何写回") || !strings.Contains(notes[0], "3 小时") {
			t.Fatalf("应恰好留一条空转止损活动并写明时长，实际 %v", notes)
		}
		if !waitTaskStatus(m, task.ID, "timeout") {
			t.Fatalf("协调器没把收尾做完，状态 %s", m.TaskStatus(task.ID))
		}
		state := task.lifecycleSnapshot()
		if state.StopReason != db.StopReasonIdle || !e.isSettling(task.ID) {
			t.Fatalf("收尾后的状态不对：%+v", state)
		}
		if provider.calls != 1 {
			t.Fatalf("应只跑终局那一轮规划（1 次模型调用），实际 %d 次", provider.calls)
		}
		if dto := taskDTO(task, "timeout"); dto.StopReason != db.StopReasonIdle {
			t.Fatalf("DTO 的 stop_reason = %q", dto.StopReason)
		}
	})
	t.Run("续跑之后计时从头来", func(t *testing.T) {
		m, task, id := newIdleTask(t, "idle resume")
		setIdleSince(t, m, id, 3*time.Hour)
		e := NewEngine(m)
		e.notePlannerRound(task.ID, false)
		e.notePlannerRound(task.ID, false)
		e.Resume(task)
		if row := idleClockOf(t, m, id); row.since == nil || time.Since(*row.since) > time.Minute {
			t.Fatal("续跑没把计时起点盖成现在")
		}
		if e.claimIdleSettle(t.Context(), task) {
			t.Fatal("刚续跑的任务不该被判空转")
		}
		if got := e.plannerEmptyRounds(task.ID); got != 0 {
			t.Fatalf("续跑之前攒下的连续空轮 %d 不该带进新一轮", got)
		}
	})
}

// 收尾被重启打断：stop_reason 已落成 idle 而任务还没终态——重载后的协调器把收尾做完再退出。
func TestIdleCoordinatorFinishesInterruptedSettle(t *testing.T) {
	m, task, id := newIdleTask(t, "idle interrupted")
	setIdleSince(t, m, id, 3*time.Hour)
	if claim, err := m.pg.ClaimIdleSettle(t.Context(), id, 3600); err != nil || !claim.Won {
		t.Fatalf("判定：claim=%+v err=%v", claim, err)
	}
	stored, err := m.pg.GetTask(id)
	if err != nil {
		t.Fatal(err)
	}
	task = taskFromPG(stored, task.Store, m.interceptor, m.pg, m.scopeSource())
	m.mu.Lock()
	m.tasks[task.ID] = task
	m.mu.Unlock()
	e := NewEngine(m)
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	e.startDeadlineCoordinator(ctx, task)
	e.runtimeMu.Lock()
	rt := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("重载后没有为待收尾的任务起协调器")
	}
	done := make(chan struct{})
	go func() { rt.wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("协调器没把收尾做完")
	}
	if m.TaskStatus(task.ID) != "timeout" || task.lifecycleSnapshot().StopReason != db.StopReasonIdle {
		t.Fatalf("协调器没收尾：status=%s stop_reason=%q", m.TaskStatus(task.ID), task.lifecycleSnapshot().StopReason)
	}
	if _, exists := e.coordStarted.Load(task.ID); exists {
		t.Fatal("协调器退出后标记没摘掉")
	}
}

// 走真实 Engine.Run：空转够久的任务在第一轮规划开头就被判下——常规规划轮一次都没跑，
// 只有终局那一轮；活动里留一条「空转止损」。
func TestPlannerLoopSettlesIdleTaskBeforePlanning(t *testing.T) {
	m, task, id := newIdleTask(t, "idle loop")
	setIdleSince(t, m, id, 3*time.Hour)
	e := NewEngine(m)
	provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitTaskStatus(m, task.ID, "timeout") {
		t.Fatalf("规划循环没把空转任务收尾，状态 %s", m.TaskStatus(task.ID))
	}
	state := task.lifecycleSnapshot()
	if state.StopReason != db.StopReasonIdle {
		t.Fatalf("stop_reason = %q，期望 %q", state.StopReason, db.StopReasonIdle)
	}
	if provider.calls != 1 {
		t.Fatalf("应只跑终局那一轮规划（1 次模型调用），实际 %d 次", provider.calls)
	}
	if notes := idleActivities(t, m, task.ExpID); len(notes) != 1 {
		t.Fatalf("应恰好留一条空转止损活动，实际 %v", notes)
	}
}

// 心跳轮的「瘦身」（图谱没变且意图在跑就跳过整轮）不能把空转判定一起跳掉：图谱没变恰恰是空转的样子。
func TestPlannerRoundSkipped(t *testing.T) {
	// 一条在排队的意图 + 与上次相同的图谱签名：正是「心跳轮可以跳过」的形态。
	newSkippedTask := func(t *testing.T) (*Manager, *Task, int64, *Engine) {
		t.Helper()
		m, task, id := newIdleTask(t, "heartbeat idle")
		if _, err := task.Store.AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "planner"); err != nil {
			t.Fatal(err)
		}
		sig, ok := task.Store.GraphSignature()
		if !ok {
			t.Fatal("图谱签名读不到")
		}
		e := NewEngine(m)
		e.plannerSig.Store(task.ID, sig)
		return m, task, id, e
	}
	settledPlanner := func(e *Engine) {
		provider := &scriptedLLMProvider{err: errors.New("test final planner unavailable")}
		planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
		e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	}

	t.Run("没空转：心跳轮照旧跳过", func(t *testing.T) {
		m, task, id, e := newSkippedTask(t)
		if !e.plannerRoundSkipped(t.Context(), task, "heartbeat") {
			t.Fatal("图谱没变且意图在跑的心跳轮应跳过")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("没空转却落了 stop_reason：%q", row.stopReason)
		}
	})
	t.Run("空转到点了：同一个心跳轮先判空转，不因为图谱没变而放过", func(t *testing.T) {
		m, task, id, e := newSkippedTask(t)
		setIdleSince(t, m, id, 3*time.Hour)
		settledPlanner(e)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		if !e.plannerRoundSkipped(ctx, task, "heartbeat") {
			t.Fatal("空转到点的心跳轮应被判下")
		}
		if state := task.lifecycleSnapshot(); state.StopReason != db.StopReasonIdle {
			t.Fatalf("stop_reason = %q，期望 %q", state.StopReason, db.StopReasonIdle)
		}
		if !waitTaskStatus(m, task.ID, "timeout") {
			t.Fatalf("协调器没把收尾做完，状态 %s", m.TaskStatus(task.ID))
		}
	})
	t.Run("边沿唤醒：图谱没变也不瘦身，没空转就照常规划", func(t *testing.T) {
		_, task, _, e := newSkippedTask(t)
		if e.plannerRoundSkipped(t.Context(), task, "edge") {
			t.Fatal("边沿唤醒不该被瘦身跳过")
		}
	})
	t.Run("暂停中的任务不判空转", func(t *testing.T) {
		m, task, id, e := newSkippedTask(t)
		setIdleSince(t, m, id, 3*time.Hour)
		e.Pause(task.ID, agent.AbortPausedByUser)
		if !e.plannerRoundSkipped(t.Context(), task, "heartbeat") {
			t.Fatal("暂停中的任务不该规划")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("暂停中的任务不该被判空转：%q", row.stopReason)
		}
	})
	t.Run("收尾中的任务不再判空转", func(t *testing.T) {
		m, task, id, e := newSkippedTask(t)
		setIdleSince(t, m, id, 3*time.Hour)
		e.markSettling(task.ID)
		if !e.plannerRoundSkipped(t.Context(), task, "edge") {
			t.Fatal("收尾中的任务不该规划")
		}
		if row := idleClockOf(t, m, id); row.stopReason != "" {
			t.Fatalf("收尾中的任务不该再被判空转：%q", row.stopReason)
		}
	})
}

// idleRecordingProvider 是按调用次序脚本的假模型：script 决定这一次请求回什么；它记下每次请求收到的完整对话。
type idleRecordingProvider struct {
	script func(turn int, yield func(llm.StreamEvent, error) bool)

	mu     sync.Mutex
	calls  int
	inputs []string
}

func (p *idleRecordingProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req.Messages)
	p.mu.Lock()
	p.calls++
	turn := p.calls
	p.inputs = append(p.inputs, string(raw))
	p.mu.Unlock()
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.script == nil {
			idleEndTurn(yield)
			return
		}
		p.script(turn, yield)
	}
}

func (p *idleRecordingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// snapshot 返回到此刻为止的调用次数与每次请求收到的对话。
func (p *idleRecordingProvider) snapshot() (int, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls, append([]string(nil), p.inputs...)
}

func idleEndTurn(yield func(llm.StreamEvent, error) bool) {
	for _, ev := range []llm.StreamEvent{
		{Type: llm.SETextDelta, Text: "没有新方向"},
		{Type: llm.SEMessageDelta, StopReason: "end_turn"},
		{Type: llm.SEMessageStop},
	} {
		if !yield(ev, nil) {
			return
		}
	}
}

// waitModelCalls 等假模型被请求到 n 次（最多 15 秒），到了返回 true。
func waitModelCalls(p *idleRecordingProvider, n int) bool {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if calls, _ := p.snapshot(); calls >= n {
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	calls, _ := p.snapshot()
	return calls >= n
}

// turnOffIdleSettle 关掉任务级空转止损，让用例只看别的层。
func turnOffIdleSettle(t *testing.T, m *Manager) {
	t.Helper()
	if err := m.pg.SetSetting(settingIdleStopSeconds, "0"); err != nil {
		t.Fatal(err)
	}
}

// TestPlannerLoopEscalatesAfterEmptyRounds 走真实 Engine.Run：连续两轮规划只说话不调工具，第三轮的输入里
// 带硬指令；第三轮调了会改变状态的工具之后，第四轮不再带。
func TestPlannerLoopEscalatesAfterEmptyRounds(t *testing.T) {
	m, task, _ := newIdleTask(t, "planner empty")
	turnOffIdleSettle(t, m)
	// 一个 open 目标：否则走 goalless 分支，根本不进规划。
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	provider := &idleRecordingProvider{script: func(turn int, yield func(llm.StreamEvent, error) bool) {
		if turn != 3 {
			idleEndTurn(yield)
			return
		}
		// 第 3 轮第一次请求：调一次 add_intent（入参不合法、会被拒，但「调了改变状态的工具」已经算数）。
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "add-1", ToolName: "add_intent"},
			{Type: llm.SEToolInputJSON, Text: `{}`},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}}
	e := NewEngine(m)
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 3)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)

	// 第 1 轮由 Run 踢；之后每次 Notify 一轮。第 3 轮里模型被请求两次（调工具、收尾）。
	if !waitModelCalls(provider, 1) {
		t.Fatal("首轮规划没跑起来")
	}
	task.Notify()
	if !waitModelCalls(provider, 2) {
		t.Fatal("第 2 轮规划没跑")
	}
	task.Notify()
	if !waitModelCalls(provider, 4) {
		t.Fatal("第 3 轮规划没跑完")
	}
	task.Notify()
	if !waitModelCalls(provider, 5) {
		t.Fatal("第 4 轮规划没跑")
	}
	_, inputs := provider.snapshot()
	if len(inputs) < 5 {
		t.Fatalf("模型应被请求至少 5 次，实际 %d", len(inputs))
	}
	// 第 3 轮里模型的两次请求带着同一份对话（硬指令在本轮的 user 输入里），所以第 3、4 次都有；
	// 第 4 轮的第一次请求是第 5 次：上一轮有状态变化，不该再带。
	const marker = "空转升级"
	for i, want := range []bool{false, false, true, true, false} {
		if got := strings.Contains(inputs[i], marker); got != want {
			t.Fatalf("第 %d 次请求里有没有硬指令 = %v，期望 %v", i+1, got, want)
		}
	}
	if !strings.Contains(inputs[2], "连续 2 轮") {
		t.Fatalf("第 3 轮的硬指令应写明连续 2 轮：%s", inputs[2][max(0, len(inputs[2])-300):])
	}
	// 第 3 轮清零之后第 4 轮又空了一轮：此刻应是 1（不是接着第 2 轮的 2 往上数）。
	if got := e.plannerEmptyRounds(task.ID); got != 1 {
		t.Fatalf("第 3 轮有状态变化应清零、第 4 轮再记 1，实际连续空轮 %d", got)
	}
}

// 走真实 Engine.Run：规划这一轮以模型错误收场，计时起点盖成现在（「想不了」不算「没想法」）。
// 任务级空转止损关着，所以没有别的东西会去盖它。
func TestPlannerFailureStampsIdleClock(t *testing.T) {
	m, task, id := newIdleTask(t, "planner failure")
	turnOffIdleSettle(t, m)
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"summary": "找出问题"}, 0, "open", "user", nil); err != nil {
		t.Fatal(err)
	}
	provider := &scriptedLLMProvider{err: errors.New("test upstream unavailable")}
	e := NewEngine(m)
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, nil })
	setIdleSince(t, m, id, 3*time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if row := idleClockOf(t, m, id); row.since != nil && time.Since(*row.since) < time.Minute {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("规划出错后计时起点没被盖成现在（模型被请求 %d 次）", provider.calls)
}

// 走真实 runIntent：worker 这一次运行以模型错误收场，计时起点盖成现在。
func TestWorkerFailureStampsIdleClock(t *testing.T) {
	m, task, id := newIdleTask(t, "worker failure")
	turnOffIdleSettle(t, m)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "fixture"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("读意图 %d：node=%v err=%v", intentID, intent, err)
	}
	// runIntent 只处理已认领（running）的意图。
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(m)
	worker := agent.NewWorker(&scriptedLLMProvider{err: errors.New("test upstream unavailable")}, "test", t.TempDir(), nil, 0, 2)
	worker.SetRunTimeout(30 * time.Second)
	setIdleSince(t, m, id, 3*time.Hour)

	if !e.runIntent(e.execContextFor(t.Context(), task.ID), task, "worker-1", worker, intent, "", "") {
		t.Fatal("runIntent 返回 false")
	}
	row := idleClockOf(t, m, id)
	if row.since == nil || time.Since(*row.since) > time.Minute {
		t.Fatal("worker 出错后计时起点没被盖成现在")
	}
}
