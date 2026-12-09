package server

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

func manualScheduleTestServer(t *testing.T) (*Server, *Scheduler) {
	t.Helper()
	dbtest.DSN(t)
	m := newTestManager(t, t.TempDir())
	// 关库由 newTestManager 登记（最先登记 → 最后执行）；还原设置在它之后登记，
	// 于是还原先于关库跑。
	t.Cleanup(restoreConcurrencySetting(t, m))
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	sc := &Scheduler{s: s, pg: m.pg, startedAt: calendarTestTime("2026-10-19T08:00:00+08:00")}
	return s, sc
}

func manualScheduleTask(t *testing.T, s *Server) *Task {
	t.Helper()
	task, err := s.m.CreateTask("manual schedule test", "test admission", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Avoid bootstrapping real agent work; this is an existing paused task.
	task.updateLifecycle(func(state *taskLifecycleState) { state.FirstRunAt = 1 })
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

func manualSchedulePlan(t *testing.T, s *Server, tasks ...*Task) *db.TaskSchedule {
	t.Helper()
	ids := []int64{}
	for _, task := range tasks {
		id, _ := strconv.ParseInt(task.ID, 10, 64)
		ids = append(ids, id)
	}
	plan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "18:00 calendar", Enabled: true, ScheduleType: "weekly", TimezoneMode: "beijing", Weekdays: []int{1, 2, 3, 4, 5}, StartTime: "18:00", EndTime: "23:00", TaskIDs: ids})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(plan.ID) })
	return plan
}

// Admission uses the real clock. Verify it wrote a live override, then freeze
// just its deadline so calendar ticks can exercise exact boundaries on any date.
func freezeManualScheduleDeadline(t *testing.T, s *Server, task *Task) {
	t.Helper()
	var until time.Time
	if err := s.m.pg.QueryRow(`SELECT schedule_manual_until FROM tasks WHERE id=$1`, task.ID).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if !until.After(time.Now()) {
		t.Fatalf("manual deadline already expired: %v", until)
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET schedule_manual_until=$2 WHERE id=$1`, task.ID, calendarTestTime("2026-10-19T23:00:00+08:00")); err != nil {
		t.Fatal(err)
	}
}

func TestCalendarManualTaskResumeSurvivesTicks(t *testing.T) {
	for _, batch := range []bool{false, true} {
		t.Run(fmt.Sprintf("batch=%v", batch), func(t *testing.T) {
			s, sc := manualScheduleTestServer(t)
			task, other := manualScheduleTask(t, s), manualScheduleTask(t, s)
			manualSchedulePlan(t, s, task, other)
			sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
			if !task.lifecycleSnapshot().Paused || !other.lifecycleSnapshot().Paused {
				t.Fatal("outside window must initially pause both tasks")
			}
			body := `{"action":"resume"}`
			if batch {
				body = fmt.Sprintf(`{"action":"resume","task_ids":[%q]}`, task.ID)
			}
			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewBufferString(body))
			req.SetPathValue("id", task.ID)
			rec := httptest.NewRecorder()
			if batch {
				s.controlTasksBatch(rec, req)
			} else {
				s.control(rec, req)
			}
			if rec.Code != http.StatusOK {
				t.Fatalf("resume: %d %s", rec.Code, rec.Body.String())
			}
			freezeManualScheduleDeadline(t, s, task)
			for _, at := range []string{"2026-10-19T17:00:05+08:00", "2026-10-19T17:00:10+08:00"} {
				sc.fireTaskSchedulesAt(calendarTestTime(at))
				if task.lifecycleSnapshot().Paused {
					t.Fatal("task-page manual resume was paused again by calendar")
				}
				if !other.lifecycleSnapshot().Paused {
					t.Fatal("manual resume started another task in the same plan")
				}
			}
			// A fresh scheduler also reads the committed override.
			sc = &Scheduler{s: s, pg: s.m.pg, startedAt: calendarTestTime("2026-10-19T17:01:00+08:00")}
			sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:01:05+08:00"))
			if task.lifecycleSnapshot().Paused {
				t.Fatal("scheduler restart lost manual resume")
			}
			sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T18:00:05+08:00"))
			if task.lifecycleSnapshot().Paused || other.lifecycleSnapshot().Paused {
				t.Fatal("regular window did not open")
			}
			sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T23:00:00+08:00"))
			if !task.lifecycleSnapshot().Paused || !other.lifecycleSnapshot().Paused {
				t.Fatal("manual override bypassed regular end boundary")
			}
		})
	}
}

func TestCalendarManualResumePreservesFIFO(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	holder, task := manualScheduleTask(t, s), manualScheduleTask(t, s)
	manualSchedulePlan(t, s, task)
	if err := s.m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	s.engine.started.Store(holder.ID, true)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	result, err := s.applyTaskControl(task, "resume")
	if err != nil || !result.Queued {
		t.Fatalf("resume should queue: %+v %v", result, err)
	}
	freezeManualScheduleDeadline(t, s, task)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:05+08:00"))
	state := task.lifecycleSnapshot()
	if state.Paused || !state.Queued {
		t.Fatalf("calendar removed manually resumed task from FIFO: %+v", state)
	}
	// Promotion uses ordinary admission, which must preserve the override.
	if err := s.m.ApplyTaskPause(holder.ID); err != nil {
		t.Fatal(err)
	}
	s.reconcileConcurrency()
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:10+08:00"))
	state = task.lifecycleSnapshot()
	if state.Paused || state.Queued {
		t.Fatalf("promotion lost manual resume: %+v", state)
	}
	if _, err := s.applyTaskControl(task, "pause"); err != nil {
		t.Fatal(err)
	}
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T18:00:05+08:00"))
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("calendar lifted explicit user pause")
	}
}

func TestCalendarManualResumeFailureDoesNotOverride(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	manualSchedulePlan(t, s, task)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.applyTaskControl(task, "resume"); err == nil {
		t.Fatal("stale resume must fail")
	}
	var manual bool
	if err := s.m.pg.QueryRow(`SELECT schedule_manual_until IS NOT NULL FROM tasks WHERE id=$1`, task.ID).Scan(&manual); err != nil {
		t.Fatal(err)
	}
	if manual {
		t.Fatal("failed resume committed a schedule override")
	}
}

func TestCalendarScheduleRunNowStillWorks(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	plan := manualSchedulePlan(t, s, task)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("id", strconv.FormatInt(plan.ID, 10))
	rec := httptest.NewRecorder()
	s.runScheduleNow(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body.String())
	}
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:05+08:00"))
	if task.lifecycleSnapshot().Paused {
		t.Fatal("schedule-page run now regressed")
	}
}

// TestCalendarRunNowOnExpiredOncePlanDoesNotStayRunning 钉住计划页「立即运行」写下的
// last_window_key='manual' 不会让一个窗口已经过去的一次性计划永久停在 running：
// 一次性计划没有未来窗口，manual 不该强制 active，下一 tick 状态必须落回 completed。
func TestCalendarRunNowOnExpiredOncePlanDoesNotStayRunning(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	plan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "once 18-20", Enabled: true,
		ScheduleType: "once", TimezoneMode: "beijing", RunDate: "2026-10-19",
		StartTime: "18:00", EndTime: "20:00", TaskIDs: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(plan.ID) })

	// 窗口已过（20:00 之后）再点「立即运行」。
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("id", strconv.FormatInt(plan.ID, 10))
	rec := httptest.NewRecorder()
	s.runScheduleNow(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body.String())
	}
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T20:05:00+08:00"))
	got, err := s.m.pg.GetTaskSchedule(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status == "running" {
		t.Fatalf("窗口已过的一次性计划在 run-now 之后仍停在 running（last_window_key=%q）", got.LastWindowKey)
	}
	if got.Status != "completed" {
		t.Fatalf("状态=%q，期望 completed", got.Status)
	}
	// 再往后一天也不能复活。
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-20T09:00:00+08:00"))
	if got, err = s.m.pg.GetTaskSchedule(plan.ID); err != nil {
		t.Fatal(err)
	}
	if got.Status != "completed" {
		t.Fatalf("次日状态=%q，期望 completed", got.Status)
	}
}

// TestCalendarRunNowOnExpiredOncePlanStillPausesAttachedTask 钉住上一轮复审点名的另一半后果：
// 挂靠任务处于暂停态时，对「窗口已过的一次性计划」点「立即运行」会走 manual 准入并把
// schedule_manual_until 写成 9999 兜底（taskManualScheduleEnd），此后 tick 的
// `schedule_manual_until > now` 恒真，任务再也不被日历暂停——计划却已经 completed。
// 修复后：过期计划的 manual 运行不该拿到无限期覆盖，下一 tick 必须把任务收回暂停。
func TestCalendarRunNowOnExpiredOncePlanStillPausesAttachedTask(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	plan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "once 18-20", Enabled: true,
		ScheduleType: "once", TimezoneMode: "beijing", RunDate: "2026-10-19",
		StartTime: "18:00", EndTime: "20:00", TaskIDs: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(plan.ID) })

	// 窗口外先让日历把任务暂停，这样 run-now 才会走 manual 准入路径。
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("窗口外任务未被日历暂停，用例前提不成立")
	}

	// 窗口已过（现在是 2026-12-06，远超 20:00）再点「立即运行」。
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("id", strconv.FormatInt(plan.ID, 10))
	rec := httptest.NewRecorder()
	s.runScheduleNow(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body.String())
	}

	// 过期计划不能留下无限期的 manual 覆盖，也不能留下一个还在未来的截止时间。
	var until time.Time
	if err := s.m.pg.QueryRow(`SELECT schedule_manual_until FROM tasks WHERE id=$1`, task.ID).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if until.Year() >= 9999 {
		t.Fatalf("过期一次性计划的 run-now 写入了 9999 兜底（schedule_manual_until=%v）", until)
	}
	if until.After(time.Now()) {
		t.Fatalf("过期一次性计划的 run-now 留下了未来覆盖（schedule_manual_until=%v）", until)
	}

	// 下一 tick（真实时钟之后）必须把任务收回暂停。
	sc.fireTaskSchedulesAt(time.Now().Add(time.Minute))
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("计划已结束后，挂靠任务没有被日历重新暂停（schedule_manual_until 未被收回）")
	}
	if got, err := s.m.pg.GetTaskSchedule(plan.ID); err != nil {
		t.Fatal(err)
	} else if got.Status != "completed" {
		t.Fatalf("计划状态=%q，期望 completed", got.Status)
	}
}

// TestCalendarReEnableDropsStaleManualKey 钉住「停用再启用」会清掉过期的 manual key：
// 否则窗口外重新启用会让计划立刻落回 running。
func TestCalendarReEnableDropsStaleManualKey(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	plan := manualSchedulePlan(t, s, task)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	req := httptest.NewRequest(http.MethodPost, "/", nil)
	req.SetPathValue("id", strconv.FormatInt(plan.ID, 10))
	rec := httptest.NewRecorder()
	s.runScheduleNow(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("run now: %d %s", rec.Code, rec.Body.String())
	}
	if got, err := s.m.pg.GetTaskSchedule(plan.ID); err != nil || got.LastWindowKey != "manual" {
		t.Fatalf("run-now 之后 last_window_key=%q err=%v，期望 manual", got.LastWindowKey, err)
	}
	if err := s.m.pg.SetTaskScheduleEnabled(plan.ID, false); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetTaskScheduleEnabled(plan.ID, true); err != nil {
		t.Fatal(err)
	}
	got, err := s.m.pg.GetTaskSchedule(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.LastWindowKey != "" {
		t.Fatalf("重新启用后 last_window_key=%q，期望被清空", got.LastWindowKey)
	}
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:05+08:00"))
	if got, err = s.m.pg.GetTaskSchedule(plan.ID); err != nil {
		t.Fatal(err)
	}
	if got.Status == "running" {
		t.Fatalf("窗口外重新启用后状态回到 running（last_window_key=%q）", got.LastWindowKey)
	}
}

func TestCalendarManualDeadlineAcrossRestart(t *testing.T) {
	s, sc := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	manualSchedulePlan(t, s, task)
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T17:00:00+08:00"))
	if _, err := s.applyTaskControl(task, "resume"); err != nil {
		t.Fatal(err)
	}
	freezeManualScheduleDeadline(t, s, task)
	// The process was down across the entire window; no active tick consumed it.
	sc = &Scheduler{s: s, pg: s.m.pg, startedAt: calendarTestTime("2026-10-19T23:05:00+08:00")}
	sc.fireTaskSchedulesAt(calendarTestTime("2026-10-19T23:05:05+08:00"))
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("restart across window retained expired manual override")
	}
}

func TestCalendarManualDeadlineUsesNextEnd(t *testing.T) {
	s, _ := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	plan := manualSchedulePlan(t, s, task)
	for _, tc := range []struct{ at, want string }{
		{"2026-10-19T17:00:00+08:00", "2026-10-19T23:00:00+08:00"},
		{"2026-10-19T19:00:00+08:00", "2026-10-19T23:00:00+08:00"},
		{"2026-10-19T23:01:00+08:00", "2026-10-20T23:00:00+08:00"},
	} {
		until, err := s.taskManualScheduleEnd(task.ID, calendarTestTime(tc.at))
		if err != nil || until == nil || !until.Equal(calendarTestTime(tc.want)) {
			t.Fatalf("at %s: deadline=%v err=%v", tc.at, until, err)
		}
	}
	if err := s.m.pg.SetTaskScheduleEnabled(plan.ID, false); err != nil {
		t.Fatal(err)
	}
	until, err := s.taskManualScheduleEnd(task.ID, calendarTestTime("2026-10-19T17:00:00+08:00"))
	if err != nil || until == nil || until.Year() != 9999 {
		t.Fatalf("disabled calendar deadline=%v err=%v", until, err)
	}
	plain := manualScheduleTask(t, s)
	until, err = s.taskManualScheduleEnd(plain.ID, calendarTestTime("2026-10-19T17:00:00+08:00"))
	if err != nil || until != nil {
		t.Fatalf("unscheduled task deadline=%v err=%v", until, err)
	}
}

// TestCalendarManualDeadlineExpiredPlanDoesNotOverrideFuturePlan 钉住多个挂靠计划取最小
// 截止时间时，「已过期/已完成」的计划不能把结果拉到 now：同一任务同时挂在一个过期的一次性
// 计划和一个窗口仍在未来的周期计划上时，run-now 的截止时间必须取有效计划的 nextEnd，
// 否则任务会在几秒后被日历重新暂停（用户看到「点了立即运行，几秒后自己停了」）。
func TestCalendarManualDeadlineExpiredPlanDoesNotOverrideFuturePlan(t *testing.T) {
	s, _ := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	expiredPlan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "expired once", Enabled: true,
		ScheduleType: "once", TimezoneMode: "beijing", RunDate: "2026-10-16",
		StartTime: "18:00", EndTime: "20:00", TaskIDs: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(expiredPlan.ID) })
	// 每天 18:00-23:00 的周期计划：2026-10-19 17:00 时窗口还在未来。
	activePlan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "daily 18-23", Enabled: true,
		ScheduleType: "weekly", TimezoneMode: "beijing", Weekdays: []int{1, 2, 3, 4, 5, 6, 7},
		StartTime: "18:00", EndTime: "23:00", TaskIDs: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(activePlan.ID) })

	now := calendarTestTime("2026-10-19T17:00:00+08:00")
	until, err := s.taskManualScheduleEnd(task.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if until == nil {
		t.Fatal("挂了窗口仍在未来的计划，截止时间不该为空")
	}
	if !until.After(now) {
		t.Fatalf("过期计划把截止时间拉到了 now 或更早：%v（now=%v）", until, now)
	}
	if !until.Equal(calendarTestTime("2026-10-19T23:00:00+08:00")) {
		t.Fatalf("截止时间=%v，期望取有效周期计划的 nextEnd 2026-10-19T23:00", until)
	}

	// 反过来：把有效计划删掉后只剩过期计划，截止时间必须塌回 now（不再无限期）。
	if err := s.m.pg.DeleteTaskSchedule(activePlan.ID); err != nil {
		t.Fatal(err)
	}
	until, err = s.taskManualScheduleEnd(task.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if until == nil || until.After(now) {
		t.Fatalf("只剩过期计划时截止时间=%v，期望不晚于 now=%v", until, now)
	}
}

// TestCalendarManualDeadlineExpiredOncePlanIsNotUnbounded 钉住 taskManualScheduleEnd 不再给
// 「窗口已过的一次性计划」发 9999 兜底：返回的截止时间不得晚于 now（否则
// schedule_manual_until 永不过期，日历再也不暂停挂靠任务）。
func TestCalendarManualDeadlineExpiredOncePlanIsNotUnbounded(t *testing.T) {
	s, _ := manualScheduleTestServer(t)
	task := manualScheduleTask(t, s)
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	plan, err := s.m.pg.CreateTaskSchedule(db.TaskScheduleInput{Name: "expired once", Enabled: true,
		ScheduleType: "once", TimezoneMode: "beijing", RunDate: "2026-10-19",
		StartTime: "18:00", EndTime: "20:00", TaskIDs: []int64{id}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTaskSchedule(plan.ID) })
	now := calendarTestTime("2026-10-19T21:00:00+08:00")
	until, err := s.taskManualScheduleEnd(task.ID, now)
	if err != nil {
		t.Fatal(err)
	}
	if until == nil || until.Year() >= 9999 {
		t.Fatalf("窗口已过的一次性计划拿到无限期覆盖：%v", until)
	}
	if until.After(now) {
		t.Fatalf("过期计划的截止时间 %v 晚于 now %v", until, now)
	}

	// 同样地，代理重连不能把过期计划的残留 manual key 当成「窗口开着」。
	if err := s.m.pg.MarkTaskScheduleManual(plan.ID); err != nil {
		t.Fatal(err)
	}
	if open, err := s.proxyResumeInsideSchedule(task.ID, now); err != nil {
		t.Fatal(err)
	} else if open {
		t.Fatal("过期一次性计划的残留 manual key 让 proxyResumeInsideSchedule 认为窗口开着")
	}
}
