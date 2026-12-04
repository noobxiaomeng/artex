package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// 本文件钉住任务 13：初始范围冻结 + 两条写入路径的启动侧判定 + 红队空范围不启动。
//
// 判点分工：冻结与「红队空初始范围不启动」在 startPrecheck（由 startTaskEngine 传
// freeze=true、其余三入口传 freeze=false）；快照缺失的拒绝启动归第一段的 Engine.Run
// （本文件不重复）。夹具沿用第一段既有写法（profileContextTestManager + newProfileContextTask
// + failOpenServer），不连 LLM、不起调度器。

// mustScopeFrozenAt 读任务当前的 scope_frozen_at（nil 表示未冻结）。
func mustScopeFrozenAt(t *testing.T, m *Manager, taskID int64) bool {
	t.Helper()
	tp, err := m.pg.GetTaskProfile(taskID)
	if err != nil {
		t.Fatalf("读任务档位: %v", err)
	}
	return tp.ScopeFrozenAt != nil
}

func taskRowID(t *testing.T, task *Task) int64 {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("解析任务 ID: %v", err)
	}
	return id
}

// installRunStub 用一个纯计数桩替换 runEngine 真正调用的引擎入口。
func installRunStub(s *Server) *int {
	var n int
	s.engineRun = func(context.Context, *Task) { n++ }
	return &n
}

// TestStartPrecheckEmptyScopeRedteam 红队任务无范围、freeze=true → ErrTaskScopeRequired。
func TestStartPrecheckEmptyScopeRedteam(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	s := failOpenServer(m, e)

	err := s.startPrecheck(context.Background(), task, true)
	if !errors.Is(err, ErrTaskScopeRequired) {
		t.Fatalf("空范围红队 precheck err = %v, want ErrTaskScopeRequired", err)
	}
}

// TestStartPrecheckSnapshotMissing profile=redteam 但快照 '{}' → precheck 必须返回
// ErrTaskProfileSnapshotMissing（安全复核问题 2：bootstrap 路径在 Engine.Run 之前就调它，
// 静默放行会让红队空范围判点整段失效）；随后 e.Run 同样拒绝启动、park 生效。
func TestStartPrecheckSnapshotMissing(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task)
	s := failOpenServer(m, e)

	if err := s.startPrecheck(context.Background(), task, true); !errors.Is(err, db.ErrTaskProfileSnapshotMissing) {
		t.Fatalf("快照缺失时 precheck err = %v，want ErrTaskProfileSnapshotMissing（不许静默放行）", err)
	}
	e.Run(context.Background(), task)
	if e.Started(task.ID) {
		t.Fatal("快照缺失的任务仍被 Engine.Run 启动")
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("快照缺失的任务在 Engine.Run 后未 park")
	}
}

// TestStartPrecheckOldTaskNoProfile profile 列为空 → nil，且 scope_frozen_at 保持 NULL（老任务不被本任务改）。
func TestStartPrecheckOldTaskNoProfile(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("降级为老任务: %v", err)
	}
	s := failOpenServer(m, e)

	if err := s.startPrecheck(context.Background(), task, true); err != nil {
		t.Fatalf("老任务 precheck 应返回 nil: %v", err)
	}
	if mustScopeFrozenAt(t, m, taskRowID(t, task)) {
		t.Fatal("老任务被本任务冻结了 scope_frozen_at")
	}
}

// TestStartPrecheckEmptyScopeGeneralAllowed general 空范围 → nil（不拦）。
func TestStartPrecheckEmptyScopeGeneralAllowed(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	s := failOpenServer(m, e)

	if err := s.startPrecheck(context.Background(), task, true); err != nil {
		t.Fatalf("general 空范围 precheck 应放行，got %v", err)
	}
}

// TestStartPrecheckIdempotentOnFrozenTask 已冻结任务再跑 startPrecheck(freeze=true) 时间戳
// 不变；判定只用冻结当时那批行（冻结后新插的非 manual 行不计入）。
func TestStartPrecheckIdempotentOnFrozenTask(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	id := taskRowID(t, task)

	// 冻结前放一条初始范围，使 redteam 不因空范围被拦。
	if _, err := m.pg.Assets().AddTaskScopeWithAction(id, db.TaskScope{TaskID: id, Kind: "root_domain", Domain: "frozen-init.test", Source: "agent"}); err != nil {
		t.Fatalf("写初始范围: %v", err)
	}
	if _, err := m.pg.FreezeTaskScope(id); err != nil {
		t.Fatalf("冻结: %v", err)
	}
	tp1, err := m.pg.GetTaskProfile(id)
	if err != nil || tp1.ScopeFrozenAt == nil {
		t.Fatalf("冻结后读时间戳: tp=%+v err=%v", tp1, err)
	}
	frozen1 := *tp1.ScopeFrozenAt

	s := failOpenServer(m, e)
	// 冻结后插一条范围外行（非 manual）：不应进冻结集，也不该导致判定变化。
	if _, err := m.pg.Assets().AddTaskScopeWithAction(id, db.TaskScope{TaskID: id, Kind: "root_domain", Domain: "post-freeze-nonmanual.test", Source: "auto"}); err != nil {
		t.Fatalf("写冻结后行: %v", err)
	}

	if err := s.startPrecheck(context.Background(), task, true); err != nil {
		t.Fatalf("已冻结且有初始范围的任务 precheck 应放行，got %v", err)
	}
	tp2, err := m.pg.GetTaskProfile(id)
	if err != nil || tp2.ScopeFrozenAt == nil {
		t.Fatalf("再跑后读时间戳: %v", err)
	}
	if !tp2.ScopeFrozenAt.Equal(frozen1) {
		t.Fatalf("startPrecheck(freeze=true) 改动了已冻结任务的时间戳: %v -> %v", frozen1, tp2.ScopeFrozenAt)
	}
	frozenRows, err := m.pg.ListFrozenScope(id)
	if err != nil {
		t.Fatalf("ListFrozenScope: %v", err)
	}
	for _, r := range frozenRows {
		if r.Domain == "post-freeze-nonmanual.test" {
			t.Fatalf("冻结集混入了冻结后非 manual 行: %+v", frozenRows)
		}
	}
}

// TestStartPrecheckSkipsFreezeBeforeGoals status='created'、无 goal、redteam 空范围 →
// startPrecheck(ctx,t,false) 返回 nil 且 scope_frozen_at 仍为 NULL（遗留 47 的守卫）。
func TestStartPrecheckSkipsFreezeBeforeGoals(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	s := failOpenServer(m, e)

	if err := s.startPrecheck(context.Background(), task, false); err != nil {
		t.Fatalf("未跑过 goals 的 created 任务 precheck(freeze=false) 应返回 nil，got %v", err)
	}
	if mustScopeFrozenAt(t, m, taskRowID(t, task)) {
		t.Fatal("未跑过 goals 的任务被冻结了 scope_frozen_at")
	}
}

// addGoalNode 模拟第 0 轮目标拆解已经写下了目标节点。
func addGoalNode(t *testing.T, task *Task) {
	t.Helper()
	if _, err := task.Store.AddNode(db.KindGoal, map[string]any{"text": "拆解出的目标"}, 0, "open", "system", nil); err != nil {
		t.Fatalf("写 goal: %v", err)
	}
}

// TestStartPrecheckResumeWithGoalsClosesFreezeWindow 启动顺序里的窄窗口：第 0 轮拆解写完
// 目标之后、冻结范围之前进程退出。重启后任务走恢复路径（freeze=false），以前因为
// 「未冻结」直接放行——红队档任务就这样没有任何初始边界地跑起来。现在：已有目标而
// 未冻结 → 补冻结并照常判定；红队档没有可判定的范围 → 拦下。
func TestStartPrecheckResumeWithGoalsClosesFreezeWindow(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	addGoalNode(t, task)
	s := failOpenServer(m, e)

	err := s.startPrecheck(context.Background(), task, false)
	if !errors.Is(err, ErrTaskScopeRequired) {
		t.Fatalf("已有目标、未冻结、空范围的红队任务走恢复路径 err = %v，want ErrTaskScopeRequired", err)
	}
	if !mustScopeFrozenAt(t, m, taskRowID(t, task)) {
		t.Fatal("恢复路径遇到「已有目标 + 未冻结」应补冻结")
	}
}

// TestStartPrecheckResumeWithGoalsAndScopeFreezes 已有目标 + 第 0 轮写下的范围行 →
// 恢复路径补冻结后放行，初始范围就是那批行。
func TestStartPrecheckResumeWithGoalsAndScopeFreezes(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	id := taskRowID(t, task)
	if _, err := m.pg.Assets().AddTaskScopeWithAction(id, db.TaskScope{TaskID: id, Kind: "root_domain", Domain: "round-zero.test", Source: "agent"}); err != nil {
		t.Fatalf("写第 0 轮的范围: %v", err)
	}
	addGoalNode(t, task)
	s := failOpenServer(m, e)

	if err := s.startPrecheck(context.Background(), task, false); err != nil {
		t.Fatalf("已有目标与范围、未冻结的任务恢复应放行，got %v", err)
	}
	if !mustScopeFrozenAt(t, m, id) {
		t.Fatal("恢复路径没有补冻结：任务会带着「未冻结」的状态跑起来")
	}
}

// TestResumeWithGoalsEmptyScopeDoesNotReachEngine 窄窗口落到引擎入口上：恢复路径
// （startAdmittedTask resume）→ 引擎桩 0 次，任务 park 成 paused_by_profile_gate。
func TestResumeWithGoalsEmptyScopeDoesNotReachEngine(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	addGoalNode(t, task)
	s := failOpenServer(m, e)
	calls := installRunStub(s)

	s.startAdmittedTask(task, "resume")

	if *calls != 0 {
		t.Fatalf("窄窗口里的红队任务恢复时仍调用了引擎 %d 次", *calls)
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused || lifecycle.PauseReason != "paused_by_profile_gate" {
		t.Fatalf("被拦任务应落成 paused_by_profile_gate，得到 paused=%v reason=%q", lifecycle.Paused, lifecycle.PauseReason)
	}
}

// TestLegacyFrozenTaskViaResumeDoesNotRefreeze 存量任务（迁移已冻结 + 2 条范围）走
// startAdmittedTask 非 bootstrap 路径 → 不重新冻结、初始范围仍是 2 条。
func TestLegacyFrozenTaskViaResumeDoesNotRefreeze(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	id := taskRowID(t, task)

	for _, dom := range []string{"legacy-a.test", "legacy-b.test"} {
		if _, err := m.pg.Assets().AddTaskScopeWithAction(id, db.TaskScope{TaskID: id, Kind: "root_domain", Domain: dom, Source: "agent"}); err != nil {
			t.Fatalf("写初始范围: %v", err)
		}
	}
	if _, err := m.pg.FreezeTaskScope(id); err != nil {
		t.Fatalf("冻结: %v", err)
	}
	tp1, err := m.pg.GetTaskProfile(id)
	if err != nil || tp1.ScopeFrozenAt == nil {
		t.Fatalf("冻结后读时间戳: %v", err)
	}
	frozen1 := *tp1.ScopeFrozenAt

	s := failOpenServer(m, e)
	installRunStub(s) // 已冻结且有 2 条范围 → 不该被拦，正常调到引擎（桩）

	s.startAdmittedTask(task, "resume")

	tp2, err := m.pg.GetTaskProfile(id)
	if err != nil || tp2.ScopeFrozenAt == nil {
		t.Fatalf("恢复后读时间戳: %v", err)
	}
	if !tp2.ScopeFrozenAt.Equal(frozen1) {
		t.Fatalf("恢复路径重新冻结了任务: %v -> %v", frozen1, tp2.ScopeFrozenAt)
	}
	rows, err := m.pg.ListFrozenScope(id)
	if err != nil {
		t.Fatalf("ListFrozenScope: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("初始范围行数 = %d, want 2", len(rows))
	}
}

// TestStartPrecheckUnblocksAfterManualScope 冻结后空范围被拦 → 加一条 source='manual' →
// 再跑 startPrecheck(freeze=false) → nil（解封通路，设计 §10.8:491）。
func TestStartPrecheckUnblocksAfterManualScope(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	id := taskRowID(t, task)

	// 首次启动冻结空范围 → 被拦。
	s := failOpenServer(m, e)
	if err := s.startPrecheck(context.Background(), task, true); !errors.Is(err, ErrTaskScopeRequired) {
		t.Fatalf("空范围红队首次启动应被拦，got %v", err)
	}
	// 用户在任务页手工加一条（source='manual'）。
	if _, err := m.pg.Assets().AddTaskScopeWithAction(id, db.TaskScope{TaskID: id, Kind: "root_domain", Domain: "manual-unblock.test", Source: "manual"}); err != nil {
		t.Fatalf("写 manual 行: %v", err)
	}
	// 恢复启动（freeze=false）应按 ListEffectiveInitialScope 放行。
	if err := s.startPrecheck(context.Background(), task, false); err != nil {
		t.Fatalf("加 manual 范围后 precheck 应放行，got %v", err)
	}
}

// TestStartPrecheckUnjudgeableScopeOnlyBlocked 安全复核问题 3：红队任务的初始范围只有
// company / icp / keyword 行时仍须被拦。这三类行能让 len(rows)==1，但执行侧对它们没有判定
// 能力（company 行被 ScopeRowsFromTaskScope 丢弃、icp 行永不命中、keyword 行只放宽），
// matcher 落到 ScopeUnknown 而 guard 对 Unknown 一律放行——一条 company 行就能让红队任务
// 启动后对任意公网主机都不触发 out_of_scope_action=ask。
func TestStartPrecheckUnjudgeableScopeOnlyBlocked(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	s := failOpenServer(m, e)

	as := m.pg.Assets()
	cid, _, err := m.pg.Companies().UpsertCompany("范围复核企业", "")
	if err != nil {
		t.Fatalf("建企业: %v", err)
	}

	cases := []struct {
		name string
		ts   db.TaskScope
	}{
		{"只有 company 行", db.TaskScope{Kind: "company", CompanyID: &cid}},
		{"只有 icp 行", db.TaskScope{Kind: "icp", Value: "京ICP备12345号"}},
		{"只有 keyword 行", db.TaskScope{Kind: "keyword", Value: "acme"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			task := newProfileContextTask(t, m, e, "redteam", "standard")
			id := taskRowID(t, task)
			row := c.ts
			row.TaskID = id
			row.Source = "agent"
			if _, err := as.AddTaskScopeWithAction(id, row); err != nil {
				t.Fatalf("写初始范围行: %v", err)
			}
			total, err := as.ListTaskScope(id)
			if err != nil {
				t.Fatalf("列范围行: %v", err)
			}
			if len(total) != 1 {
				t.Fatalf("预置条件：范围行数 = %d, want 1: %+v", len(total), total)
			}
			if err := s.startPrecheck(context.Background(), task, true); !errors.Is(err, ErrTaskScopeRequired) {
				t.Fatalf("只有不可判定范围行的红队任务 precheck err = %v, want ErrTaskScopeRequired", err)
			}
		})
	}
}

// TestParkedTaskVisibleAsPaused 被拦任务 lifecycle.Paused==true 且 PauseReason==
// "paused_by_profile_gate"（DTO 能看到，不只 Engine 内存标志）。
func TestParkedTaskVisibleAsPaused(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")

	e.parkProfileStartBlocked(task, errors.New("测试原因"))
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused {
		t.Fatal("被拦任务的 lifecycle.Paused 应为 true（DTO 可见）")
	}
	if lifecycle.PauseReason != "paused_by_profile_gate" {
		t.Fatalf("PauseReason = %q, want paused_by_profile_gate", lifecycle.PauseReason)
	}
	if !e.IsPaused(task.ID) {
		t.Fatal("被拦任务的内存暂停屏障未装上")
	}
}

// TestEngineRunNotCalledWhenBlocked 注入 s.engineRun 桩计数；redteam 空范围走改造后的
// startTaskEngine → 桩 0 次（遗留 51：旧 startTaskEngine 直接 s.engine.Run，桩永不被调）。
func TestEngineRunNotCalledWhenBlocked(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir() // startTaskEngine 的 createGoals 会用到 transcript/evidence 目录
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	s := failOpenServer(m, e)
	calls := installRunStub(s)

	s.startTaskEngine(task)

	if *calls != 0 {
		t.Fatalf("红队空范围走 startTaskEngine 仍调用了引擎 %d 次", *calls)
	}
}

// TestEngineRunCalledForOldTask 老任务（profile 列为空）→ 桩 1 次（nil 回退与 engineRunFor 都不误伤）。
func TestEngineRunCalledForOldTask(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir() // startTaskEngine 的 createGoals 会用到 transcript/evidence 目录
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("降级为老任务: %v", err)
	}
	s := failOpenServer(m, e)
	calls := installRunStub(s)

	s.startTaskEngine(task)

	if *calls != 1 {
		t.Fatalf("老任务走 startTaskEngine 应调用引擎 1 次，got %d", *calls)
	}
}

// TestAllEngineEntrypointsGated 三条非 bootstrap 入口（startAdmittedTask resume /
// restoreTaskRuntimes / setActive）的冻结态语义：
//   - 已冻结且空范围（被拦后 resume 的典型状态）→ 全部不调引擎、park 成暂停；
//   - 未冻结（还没跑过 goals，如 created 首跑恢复）→ 全部照常调引擎（R7：既不冻结也不拦）；
//   - 老任务照常调引擎。
func TestAllEngineEntrypointsGated(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	s := failOpenServer(m, e)

	// freezeEmptyRedteam 建一个 redteam 任务并冻结成空范围（模拟「被拦后待 resume」）。
	freezeEmptyRedteam := func(t *testing.T) *Task {
		t.Helper()
		task := newProfileContextTask(t, m, e, "redteam", "standard")
		if _, err := m.pg.FreezeTaskScope(taskRowID(t, task)); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		return task
	}

	t.Run("startAdmittedTask resume 已冻结空范围不调引擎并 park", func(t *testing.T) {
		task := freezeEmptyRedteam(t)
		calls := installRunStub(s)
		s.startAdmittedTask(task, "resume")
		if *calls != 0 {
			t.Fatalf("已冻结空范围 redteam 经 startAdmittedTask(resume) 调用了引擎 %d 次", *calls)
		}
		if !e.IsPaused(task.ID) {
			t.Fatal("被拦的冻结空范围任务应 park 成暂停")
		}
	})

	t.Run("startAdmittedTask resume 未冻结照常调引擎", func(t *testing.T) {
		task := newProfileContextTask(t, m, e, "redteam", "standard") // 未冻结
		calls := installRunStub(s)
		s.startAdmittedTask(task, "resume")
		if *calls != 1 {
			t.Fatalf("未冻结任务经 startAdmittedTask(resume) 应调引擎 1 次（R7 不拦），got %d", *calls)
		}
		if e.IsPaused(task.ID) {
			t.Fatal("未冻结任务不该被 park（R7：既不冻结也不拦）")
		}
	})

	t.Run("restoreTaskRuntimes 已冻结空范围不调引擎（夹边界）", func(t *testing.T) {
		m2 := profileContextTestManager(t)
		e2 := NewEngine(m2)
		owned := newProfileContextTask(t, m2, e2, "redteam", "standard")
		if _, err := m2.pg.FreezeTaskScope(taskRowID(t, owned)); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		s2 := failOpenServer(m2, e2)
		restoreOwnedTasksOnly(t, s2, e2, owned.ID)

		var ownedCalls int
		inner := s2.engineRun
		if inner == nil {
			inner = e2.Run
		}
		s2.engineRun = func(ctx context.Context, tk *Task) {
			if tk.ID == owned.ID {
				ownedCalls++
				return
			}
			inner(ctx, tk)
		}

		s2.restoreTaskRuntimes()

		if ownedCalls != 0 {
			t.Fatalf("已冻结空范围 redteam 经 restoreTaskRuntimes 调用了引擎 %d 次", ownedCalls)
		}
		if e2.Started(owned.ID) {
			t.Fatal("已冻结空范围 redteam 经 restoreTaskRuntimes 被启动了循环")
		}
	})

	t.Run("setActive 已冻结空范围不调引擎并 park", func(t *testing.T) {
		task3 := freezeEmptyRedteam(t)
		calls := installRunStub(s)
		m.SetActive(task3.ID)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/tasks/active", strings.NewReader(`{"id":"`+task3.ID+`"}`))
		s.setActive(w, r)
		if w.Code != 503 {
			t.Fatalf("setActive 阻断状态码 = %d, want 503 (body=%s)", w.Code, w.Body.String())
		}
		if *calls != 0 {
			t.Fatalf("已冻结空范围 redteam 经 setActive 调用了引擎 %d 次", *calls)
		}
		if !e.IsPaused(task3.ID) {
			t.Fatal("被拦的 setActive 任务应 park 成暂停")
		}
	})

	t.Run("setActive 未冻结照常调引擎", func(t *testing.T) {
		task4 := newProfileContextTask(t, m, e, "redteam", "standard") // 未冻结
		calls := installRunStub(s)
		m.SetActive(task4.ID)
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodPost, "/api/tasks/active", strings.NewReader(`{"id":"`+task4.ID+`"}`))
		s.setActive(w, r)
		if w.Code != 200 {
			t.Fatalf("setActive 未冻结状态码 = %d, want 200 (body=%s)", w.Code, w.Body.String())
		}
		if *calls != 1 {
			t.Fatalf("未冻结任务经 setActive 应调引擎 1 次，got %d", *calls)
		}
	})

	t.Run("老任务照常调引擎", func(t *testing.T) {
		old := newProfileContextTask(t, m, e, "general", "standard")
		if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, old.ID); err != nil {
			t.Fatalf("降级为老任务: %v", err)
		}
		calls := installRunStub(s)
		s.startAdmittedTask(old, "resume")
		if *calls != 1 {
			t.Fatalf("老任务经 startAdmittedTask 应调用引擎 1 次，got %d", *calls)
		}
	})

	t.Run("老任务照常调引擎", func(t *testing.T) {
		old := newProfileContextTask(t, m, e, "general", "standard")
		if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, old.ID); err != nil {
			t.Fatalf("降级为老任务: %v", err)
		}
		calls := installRunStub(s)
		s.startAdmittedTask(old, "resume")
		if *calls != 1 {
			t.Fatalf("老任务经 startAdmittedTask 应调用引擎 1 次，got %d", *calls)
		}
	})
}

// ---- 安全复核修复（任务 15 收尾：快照读不到时 startPrecheck 不许静默放行）----

// TestStartPrecheckProfileReadFailureFailsClosed 复核问题 2 的直接判点：profileRuntimeForTask
// 报错时 startPrecheck 必须返回错误（由调用方 park 成 paused_by_profile_gate），不许 return nil
// 把「红队空初始范围不启动」这一条静默漏掉。
func TestStartPrecheckProfileReadFailureFailsClosed(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	breakProfileSnapshot(t, m, task) // 快照 '{}' + 清缓存
	s := failOpenServer(m, e)

	err := s.startPrecheck(context.Background(), task, true)
	if err == nil {
		t.Fatal("快照读不到时 startPrecheck 静默放行（红队空范围判点被整段跳过）")
	}
	if !errors.Is(err, db.ErrTaskProfileSnapshotMissing) {
		t.Fatalf("err = %v，应包装 ErrTaskProfileSnapshotMissing（调用方据此 park）", err)
	}
}

// TestStartTaskEngineBlocksBrokenSnapshotWithWarmCache 复核问题 2 的可达形态：缓存里还有
// 同档位的最后一份快照（profileRuntimeForTask 因此不报错），但库里的快照已被写坏、而任务
// 是「空初始范围的红队任务」。此前的 startPrecheck 在 TaskProfileDefinition 报错时 return nil，
// bootstrap 路径于是照常跑第 0 轮拆解并写 goal，之后才由 Engine.Run 拒绝——拒绝晚了，且已经
// 产出按通用行为判定的结果。期望：一次 LLM 都不发、goal 节点数不变、任务落 paused_by_profile_gate。
func TestStartTaskEngineBlocksBrokenSnapshotWithWarmCache(t *testing.T) {
	m := profileContextTestManager(t)
	m.dir = t.TempDir() // createGoals 会用到 transcript/evidence 目录
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热缓存: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	s := failOpenServer(m, e)
	s.ctx = context.Background()

	before := len(mustGoalNodes(t, task))
	s.startTaskEngine(task)
	if got := len(mustGoalNodes(t, task)); got != before {
		t.Fatalf("被拦的任务仍写了 goal 节点: before=%d after=%d", before, got)
	}
	if e.Started(task.ID) {
		t.Fatal("快照坏掉的红队空范围任务仍被启动")
	}
	lifecycle := task.lifecycleSnapshot()
	if !lifecycle.Paused || lifecycle.PauseReason != "paused_by_profile_gate" {
		t.Fatalf("未落成持久暂停：paused=%v reason=%q，want true/paused_by_profile_gate",
			lifecycle.Paused, lifecycle.PauseReason)
	}
	if v, ok := e.runProfiles.Load(task.ID); ok {
		t.Fatalf("被拦的任务不该留下本次运行的 Runtime: %+v", v)
	}
}

// TestProfileStartBlockedTextByCause 「因档位被拦下」的提示要按原因给出下一步：红队档空范围时该去
// 登记范围，不能写成「修快照」；读范围失败指向数据库恢复；其它原因（快照读不到等）才提快照。
func TestProfileStartBlockedTextByCause(t *testing.T) {
	detail, summary := profileStartBlockedText(fmt.Errorf("%w: 任务 7", ErrTaskScopeRequired))
	if !strings.Contains(summary, "登记") || strings.Contains(summary, "快照") {
		t.Fatalf("空范围的提示应引导登记范围、不提快照：summary=%q", summary)
	}
	if !strings.Contains(detail, "测试范围") {
		t.Fatalf("空范围的暂停详情应说明档位要求测试范围：detail=%q", detail)
	}

	detail, summary = profileStartBlockedText(fmt.Errorf("%w: 读任务 7 初始范围失败: 连接被拒", ErrTaskScopeUnreadable))
	if !strings.Contains(summary, "初始范围") || strings.Contains(summary, "快照") || !strings.Contains(summary, "连接被拒") {
		t.Fatalf("读范围失败的提示应带上原因、不提快照：summary=%q", summary)
	}
	if !strings.Contains(detail, "连接被拒") {
		t.Fatalf("读范围失败的暂停详情应带上原因：detail=%q", detail)
	}

	detail, summary = profileStartBlockedText(fmt.Errorf("%w: 快照为空", db.ErrTaskProfileSnapshotMissing))
	if !strings.Contains(summary, "快照") || !strings.Contains(detail, "快照") {
		t.Fatalf("快照读不到的提示应提快照：detail=%q summary=%q", detail, summary)
	}
}
