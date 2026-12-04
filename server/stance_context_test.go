package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住 server 侧的口径取值与注入：
//   - stanceRuntimeFields 纯函数的边界；
//   - profileRuntimeForTask 从 DB 取口径（不读内存 Task.Stance）；
//   - 口径经 07 已装好的注入链真正到达 worker 的 ctx。
// 夹具全部复用 task_profile_context_test.go 的 profileContextTestManager /
// newProfileContextTask（隔离库守卫在 helper 内部完成）。

func TestStanceRuntimeFields(t *testing.T) {
	tests := []struct {
		name      string
		raw       string
		wantSt    string
		wantTail  string
	}{
		{name: "空串归 standard", raw: "", wantSt: "standard", wantTail: ""},
		{name: "standard 通过", raw: "standard", wantSt: "standard", wantTail: ""},
		{name: "no_refusal 带尾块", raw: "no_refusal", wantSt: "no_refusal", wantTail: agent.DelegationTailNoRefusal},
		{name: "未知值退回 standard 且不 panic", raw: "yolo", wantSt: "standard", wantTail: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			st, tail := stanceRuntimeFields(tt.raw)
			if st != tt.wantSt || tail != tt.wantTail {
				t.Fatalf("stanceRuntimeFields(%q) = (%q, %q)，want (%q, %q)", tt.raw, st, tail, tt.wantSt, tt.wantTail)
			}
		})
	}
}

// TestProfileRuntimeFillsStanceFromDB profileRuntimeForTask 把 DB 的 stance 填进 Runtime，
// 并顺带断言 07 已填的档案位字段（Key）没被弄坏。
func TestProfileRuntimeFillsStanceFromDB(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "no_refusal")
	pr, err := profileRuntimeForTask(m.PG(), task)
	if err != nil {
		t.Fatalf("profileRuntimeForTask: %v", err)
	}
	if pr == nil {
		t.Fatal("红队档任务应当拿到 Runtime")
	}
	if pr.Key != "redteam" {
		t.Fatalf("pr.Key = %q，want redteam（07 的字段填充被破坏）", pr.Key)
	}
	if pr.Stance != "no_refusal" {
		t.Fatalf("pr.Stance = %q，want no_refusal", pr.Stance)
	}
	if pr.StanceTail != agent.DelegationTailNoRefusal {
		t.Fatalf("pr.StanceTail = %q，want DelegationTailNoRefusal", pr.StanceTail)
	}
}

// TestProfileRuntimeTakesDBStanceNotMemoryCopy 关键回归：口径真值只来自 DB，不读内存
// Task.Stance。两个方向都由 DB 定胜负（不许 t.Skip——skip 会让偷偷读内存的实现静默通过）。
func TestProfileRuntimeTakesDBStanceNotMemoryCopy(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "standard")

	// 方向一：只改库（模拟任务 15 换档），不动内存 task.Stance → 必须读到 no_refusal。
	if _, err := m.PG().Exec(`UPDATE tasks SET stance='no_refusal' WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("改库 stance 为 no_refusal: %v", err)
	}
	pr, err := profileRuntimeForTask(m.PG(), task)
	if err != nil {
		t.Fatalf("profileRuntimeForTask: %v", err)
	}
	if pr == nil || pr.Stance != "no_refusal" {
		t.Fatalf("只改库后 pr.Stance = %+v，want no_refusal（实现没读库）", pr)
	}

	// 方向二：库改回 standard，但把内存 task.Stance 强设为 no_refusal → 必须读到 standard。
	if _, err := m.PG().Exec(`UPDATE tasks SET stance='standard' WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("改库 stance 为 standard: %v", err)
	}
	task.Stance = "no_refusal"
	pr, err = profileRuntimeForTask(m.PG(), task)
	if err != nil {
		t.Fatalf("profileRuntimeForTask: %v", err)
	}
	if pr == nil || pr.Stance != "standard" {
		t.Fatalf("库为 standard、内存为 no_refusal 时 pr = %+v，want standard（实现读了内存副本）", pr)
	}
}

// TestStanceReachesWorkerCtx 验证 07 的注入链会把带口径的 Runtime 送到 worker ctx：不重装
// Runtime，只用 Engine.Run 与 execContextFor→clockCtx→WithTaskContext 两条真实派生链各取一次。
func TestStanceReachesWorkerCtx(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "no_refusal")

	// 复现 startTaskEngine 的真实顺序：先用不带 Runtime 的父 ctx 预置 execCtx，再 Run。
	_ = e.execContextFor(context.Background(), task.ID)
	e.Run(context.Background(), task)

	if e.ProfileStartBlocked(task.ID) {
		t.Fatal("快照可读却被档位判点暂停")
	}
	if !e.Started(task.ID) {
		t.Fatal("Engine.Run 没有启动任务")
	}
	e.runtimeMu.Lock()
	rt := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("Engine.Run 未注册任务 goroutine 组")
	}
	fromRun := taskprofile.RuntimeFrom(rt.context())
	if fromRun == nil {
		t.Fatal("Engine.Run 的 loop ctx 上没有 Runtime")
	}
	if fromRun.Stance != "no_refusal" || fromRun.StanceTail != agent.DelegationTailNoRefusal {
		t.Fatalf("Run 链口径 = (%q, %q)，want (no_refusal, DelegationTailNoRefusal)", fromRun.Stance, fromRun.StanceTail)
	}

	// worker 链：execContextFor → clockCtx → WithTaskContext。
	base := e.execContextFor(context.Background(), task.ID)
	workCtx, cancel := context.WithCancelCause(e.clockCtx(base, task, false))
	defer cancel(nil)
	workCtx = intercept.WithTaskContext(workCtx, task.ID, "work#1", func(db.Activity) {})
	fromWork := taskprofile.RuntimeFrom(workCtx)
	if fromWork == nil {
		t.Fatal("worker ctx 上没有 Runtime")
	}
	if fromWork != fromRun {
		t.Fatalf("worker 与 Run 拿到的不是同一指针：work=%p run=%p", fromWork, fromRun)
	}
	if fromWork.Stance != "no_refusal" || fromWork.StanceTail != agent.DelegationTailNoRefusal {
		t.Fatalf("worker 链口径 = (%q, %q)，want (no_refusal, DelegationTailNoRefusal)", fromWork.Stance, fromWork.StanceTail)
	}
}
