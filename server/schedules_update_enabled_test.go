package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestUpdateScheduleKeepsEnabledWhenOmitted 钉住 PATCH 不带 enabled 时沿用旧值。
//
// decodeSchedule 曾经在请求省略 enabled 时无条件塞 enabled=true，使 scheduleInput 里
// 「沿用 existing.Enabled」的分支成了死代码：对已停用的计划发 PATCH（哪怕只改名字）会把它
// 重新启用、顺带清空 last_window_key，下一个 5 秒 tick 进入当前窗口、把计划暂停的任务又拉起来。
func TestUpdateScheduleKeepsEnabledWhenOmitted(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	plan, err := m.pg.CreateTaskSchedule(db.TaskScheduleInput{
		Name: "停用的计划", Enabled: false, ScheduleType: "weekly", TimezoneMode: "beijing",
		Weekdays: []int{1, 2, 3, 4, 5}, StartTime: "09:00", EndTime: "18:00",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTaskSchedule(plan.ID) })

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// 隔离库是共享的：New 会全量恢复库里的任务，先把别家任务挡在恢复边界外。
	clampRestoreBoundary(t, m)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}

	// 只带 name（前端「改名」就是这个形状），enabled 字段整个缺席。
	body := `{"name":"改个名字","timezone_mode":"beijing","schedule_type":"weekly","weekdays":[1,2,3,4,5],"start_time":"09:00","end_time":"18:00"}`
	req := httptest.NewRequest(http.MethodPatch, "/api/schedules/"+strconv.FormatInt(plan.ID, 10), strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.SetPathValue("id", strconv.FormatInt(plan.ID, 10))
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PATCH 计划: %d %s", rec.Code, rec.Body.String())
	}

	got, err := m.pg.GetTaskSchedule(plan.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Enabled {
		t.Fatalf("PATCH 省略 enabled 把已停用的计划重新启用了（enabled=%v）", got.Enabled)
	}
	if got.Name != "改个名字" {
		t.Fatalf("同一次 PATCH 的其它字段应正常保存，name=%q", got.Name)
	}
	// 状态也得留在 paused：enabled=true 的 UPDATE 会把 status 拉回 waiting，
	// 下一个 5 秒 tick 就进当前窗口、把计划暂停的任务又拉起来。
	if got.Status != "paused" {
		t.Fatalf("停用的计划被 PATCH 后 status 应为 paused，实际 %q", got.Status)
	}
}

// TestCreateScheduleDefaultsEnabled 是上面那条的对照组：新建时省略 enabled 仍是启用。
// 修法只动 update 的继承分支，新建默认值由 scheduleInput 的 enabled := true 提供。
func TestCreateScheduleDefaultsEnabled(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clampRestoreBoundary(t, m)
	s := New(ctx, m, t.TempDir(), t.TempDir(), t.TempDir())
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	body := `{"name":"新计划默认启用","timezone_mode":"beijing","schedule_type":"weekly","weekdays":[1],"start_time":"09:00","end_time":"10:00"}`
	req := httptest.NewRequest(http.MethodPost, "/api/schedules", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST 计划: %d %s", rec.Code, rec.Body.String())
	}
	var id int64
	if err := m.pg.QueryRow(`SELECT id FROM task_schedules WHERE name='新计划默认启用' ORDER BY id DESC LIMIT 1`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTaskSchedule(id) })
	got, err := m.pg.GetTaskSchedule(id)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Enabled {
		t.Fatalf("新建时省略 enabled 应默认启用，实际 enabled=%v", got.Enabled)
	}
}
