package server

import (
	"context"
	"database/sql"
	"errors"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/intercept"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
)

// profileContextTestManager 建一个只连库的轻量 Manager：不起调度器、不起归档 worker。
// 用例自建自清，能在同一个 artex_test 库反复跑。
func profileContextTestManager(t *testing.T) *Manager {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)
	// assets 与生产 NewManager 一致地接上：规则模式（fallbackChat）等分支会读它，
	// 缺了会让「本该断言失败」的用例变成 nil 解引用 panic（红得不是地方）。
	return &Manager{pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg)}
}

// newProfileContextTask 建一个挂了红队档的任务，并清掉进程级缓存（跨用例存活，不清就会
// 让「未命中才返回错误」那条分支永远测不到）。清理顺序：先注册删行、后注册停引擎，
// 让 StopTask（停 goroutine、清缓存）先跑，删行后跑。
func newProfileContextTask(t *testing.T, m *Manager, e *Engine, profile, stance string) *Task {
	t.Helper()
	task, err := m.CreateTaskWithOptions("档位上下文", "验证档位 Runtime 注入", db.TaskCreateOptions{
		Profile: profile,
		Stance:  stance,
	})
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	id := task.ID
	t.Cleanup(func() {
		lastProfileRuntime.Delete(id)
		if _, err := m.DeleteTask(id, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理任务 %s: %v", id, err)
		}
	})
	if e != nil {
		t.Cleanup(func() { e.StopTask(id) })
	}
	lastProfileRuntime.Delete(id)
	return task
}

// TestProfileRuntimeOldTaskIsNil 老任务（profile 列为空）走通用档原路径：nil,nil 且不报
// 快照缺失。模拟未挂档位必须直接改库——CreateTaskWithOptions 会把空 profile 归一成 general。
func TestProfileRuntimeOldTaskIsNil(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "general", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	pr, err := profileRuntimeForTask(m.pg, task)
	if err != nil {
		t.Fatalf("老任务不该报错: %v", err)
	}
	if pr != nil {
		t.Fatalf("老任务应当返回 nil Runtime，got %+v", pr)
	}
}

// TestProfileRuntimeSnapshotMissingErrors 挂了档位但快照读不到，且进程里没有缓存：
// 必须原样返回 ErrTaskProfileSnapshotMissing（调用方据此拒绝启动），不回退通用档。
func TestProfileRuntimeSnapshotMissingErrors(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	pr, err := profileRuntimeForTask(m.pg, task)
	if !errors.Is(err, db.ErrTaskProfileSnapshotMissing) {
		t.Fatalf("err = %v，want ErrTaskProfileSnapshotMissing", err)
	}
	if pr != nil {
		t.Fatalf("读不到快照时不该给出 Runtime: %+v", pr)
	}
}

// TestProfileRuntimeFillsSnapshotFields 构造出的 Runtime 字段来自快照：变体、尾块、版本、
// 三张禁用表都要填满（任务 08 的过滤器全量读这三张表，07 不填等于红队档不过滤）。
func TestProfileRuntimeFillsSnapshotFields(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "standard")
	pr, err := profileRuntimeForTask(m.pg, task)
	if err != nil {
		t.Fatalf("profileRuntimeForTask: %v", err)
	}
	if pr == nil {
		t.Fatal("红队档任务应当拿到 Runtime")
	}
	if pr.Key != "redteam" || pr.Variant != "redteam" {
		t.Fatalf("Key/Variant = %q/%q，want redteam/redteam", pr.Key, pr.Variant)
	}
	if pr.Version == "" || pr.PromptTail == "" {
		t.Fatalf("Version/PromptTail 为空：%+v", pr)
	}
	skills := map[string]bool{}
	for _, s := range pr.DisabledSkills {
		skills[s] = true
	}
	for _, want := range []string{"clown-src", "fofa-src"} {
		if !skills[want] {
			t.Fatalf("DisabledSkills 缺 %q：%v", want, pr.DisabledSkills)
		}
	}
	for _, want := range []string{"burp", "fofa", "snoweyes"} {
		found := false
		for _, got := range pr.DisabledMCP {
			if got == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("DisabledMCP 缺 %q：%v", want, pr.DisabledMCP)
		}
	}

	// 改快照里的尾块后重读，以快照为准（与内嵌 yaml 解耦：yaml 里不是这个串）。
	const snapshotTail = "快照专属尾块"
	tp, err := m.pg.GetTaskProfile(mustParseTaskID(t, task.ID))
	if err != nil {
		t.Fatalf("GetTaskProfile: %v", err)
	}
	edited := *tp.Definition
	edited.Prompt.Tail = snapshotTail
	raw, err := db.MarshalProfileSnapshot(&edited)
	if err != nil {
		t.Fatalf("MarshalProfileSnapshot: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, task.ID, string(raw)); err != nil {
		t.Fatal(err)
	}
	lastProfileRuntime.Delete(task.ID) // 丢掉旧缓存，强制重读快照
	again, err := profileRuntimeForTask(m.pg, task)
	if err != nil {
		t.Fatalf("重读 profileRuntimeForTask: %v", err)
	}
	if again.PromptTail != snapshotTail {
		t.Fatalf("PromptTail = %q，want 快照里的 %q", again.PromptTail, snapshotTail)
	}
}

// TestProfileRuntimeCachedOnReadFailure 先成功读一次（缓存已写入）→ 把快照弄坏 → 再读必须
// 用内存里最后一次快照，并返回 nil 错误，而不是把任务当成「没挂档位」放行。
func TestProfileRuntimeCachedOnReadFailure(t *testing.T) {
	m := profileContextTestManager(t)
	task := newProfileContextTask(t, m, nil, "redteam", "standard")
	first, err := profileRuntimeForTask(m.pg, task)
	if err != nil || first == nil {
		t.Fatalf("首次读取失败: pr=%+v err=%v", first, err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	again, err := profileRuntimeForTask(m.pg, task)
	if err != nil {
		t.Fatalf("有缓存时不该报错: %v", err)
	}
	if again != first {
		t.Fatalf("缓存未命中：again=%p first=%p", again, first)
	}
	if again.Key != "redteam" {
		t.Fatalf("缓存里的 Key = %q，want redteam", again.Key)
	}
}

// TestProfileRuntimePlannerAndWorkerCtxAgree 本任务的核心断言（评审关注点 7/12）：
// planner 与 worker 的真实 ctx 派生链都能 RuntimeFrom 到同一个指针，且三张禁用表已按快照填充。
func TestProfileRuntimePlannerAndWorkerCtxAgree(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")

	// 复现 startTaskEngine 的真实顺序：先用不带 Runtime 的父 ctx 预置 execCtx，再 Run。
	sctx := context.Background()
	_ = e.execContextFor(sctx, task.ID)
	e.Run(sctx, task)

	// ① Run 装进了 registerTaskRoutines 的入参 ctx：planner 与全部 worker 的 goroutine
	// 都从它派生。
	e.runtimeMu.Lock()
	rt := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("Engine.Run 未注册任务 goroutine 组")
	}
	fromRun := taskprofile.RuntimeFrom(rt.ctx)
	if fromRun == nil || fromRun.Key != "redteam" {
		t.Fatalf("Engine.Run 未把 Runtime 装进 loop ctx: %+v", fromRun)
	}

	// ② planner 侧：execContextFor 返回的是 startTaskEngine 预置的那份（无 Runtime）→
	// 必须靠缓存回补。
	base := e.execContextFor(context.Background(), task.ID)
	pctx, perr := taskAgentContext(e.clockCtx(base, task, false), m.PG(), task, "planner", nil)
	if perr != nil {
		t.Fatalf("planner 档位装载失败: %v", perr)
	}
	// ③ worker 侧：engine.go 的 execContextFor → workCtx → WithTaskContext 同一条派生链。
	wctx := intercept.WithTaskContext(e.clockCtx(base, task, false), task.ID, "work#1", func(db.Activity) {})

	pr, pw := taskprofile.RuntimeFrom(pctx), taskprofile.RuntimeFrom(wctx)
	if pr == nil || pw == nil || pr != fromRun || pw != fromRun || pr != pw || pr.Key != "redteam" {
		t.Fatalf("planner=%+v worker=%+v run=%+v", pr, pw, fromRun)
	}
	if len(pw.DisabledTools) == 0 && len(pw.DisabledSkills) == 0 && len(pw.DisabledMCP) == 0 {
		t.Fatalf("禁用表未从快照填充: %+v", pw)
	}
}

// TestProfileRuntimeRunRefusesMissingSnapshot 契约裁定 4：「快照读不到就不启动」的判点必须覆盖
// Engine.Run。挂了档位但快照损坏且进程里没有缓存 → Run 不注册任何 goroutine 组（等价于
// 不启动），并记日志；不回退通用档。
func TestProfileRuntimeRunRefusesMissingSnapshot(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	lastProfileRuntime.Delete(task.ID)

	e.Run(context.Background(), task)

	if e.Started(task.ID) {
		t.Fatal("快照读不到的任务仍被启动（Run 未拒绝启动）")
	}
	e.runtimeMu.Lock()
	_, registered := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if registered {
		t.Fatal("快照读不到的任务仍注册了 goroutine 组")
	}
	// 真正的「不启动」也意味着没有留下可复用的 exec ctx 之外的副作用；这里确认缓存没被
	// 写成「无档位」。
	if _, ok := lastProfileRuntime.Load(task.ID); ok {
		t.Fatal("快照读失败不该写缓存")
	}
}

// TestProfileRuntimeRunStartsFromCacheOnReadFailure 有缓存时反而不拒绝：设计 §10.7 的口径是
// 「用内存里最后一次快照」。
func TestProfileRuntimeRunStartsFromCacheOnReadFailure(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热缓存: %v", err)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	e.Run(context.Background(), task)
	if !e.Started(task.ID) {
		t.Fatal("有缓存时应当照常启动")
	}
	e.runtimeMu.Lock()
	rt := e.runtimes[task.ID]
	e.runtimeMu.Unlock()
	if rt == nil {
		t.Fatal("有缓存时未注册 goroutine 组")
	}
	if got := taskprofile.RuntimeFrom(rt.ctx); got == nil || got.Key != "redteam" {
		t.Fatalf("缓存里的 Runtime 未装进 loop ctx: %+v", got)
	}
}

// TestProfileRuntimeDetachedIntentRefusesMissingSnapshot 同一条判点必须覆盖 chat 续跑的独立
// 入口（不经 Engine.Run）。
func TestProfileRuntimeDetachedIntentRefusesMissingSnapshot(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := m.pg.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	lastProfileRuntime.Delete(task.ID)
	err := e.runDetachedIntent(context.Background(), task, 1, "req", "hi", "hi")
	if !errors.Is(err, db.ErrTaskProfileSnapshotMissing) {
		t.Fatalf("runDetachedIntent err = %v，want ErrTaskProfileSnapshotMissing", err)
	}
}

// TestProfileRuntimeExecContextInjectsCacheWithoutDB（复核回退后的真实契约）：任务跑过之后
// （启动链已把 Runtime 写进进程级缓存），带着没有 Runtime 的 ctx 调 execContextFor，拿到的
// 必须是缓存里那一份。这条链路刻意不接触数据库：调用用的引擎挂着一个**已关闭**的库句柄，
// 只要注入链顺手查一次库就会拿到 "database is closed" 而交不出 Runtime——用例能过就说明
// 注入只来自缓存。
func TestProfileRuntimeExecContextInjectsCacheWithoutDB(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "redteam", "standard")

	// 真实启动一次：缓存由启动链（profileRuntimeForTask）写入。
	e.Run(context.Background(), task)
	cached, ok := lastProfileRuntime.Load(task.ID)
	if !ok {
		t.Fatal("前置不成立：任务跑过之后缓存里应有该任务的 Runtime")
	}
	want := cached.(*taskprofile.Runtime)

	// 离线引擎：库句柄已关闭，任何一次查询都会失败（不会有可用连接留给注入链）。
	raw, err := sql.Open("pgx", dbtest.DSN(t))
	if err != nil {
		t.Fatalf("open raw sql handle: %v", err)
	}
	if err := raw.Close(); err != nil {
		t.Fatalf("close raw sql handle: %v", err)
	}
	offline := NewEngine(&Manager{pg: &db.DB{DB: raw}, tasks: map[string]*Task{}})
	got := taskprofile.RuntimeFrom(offline.execContextFor(context.Background(), task.ID))
	if got != want {
		t.Fatalf("execContextFor 未注入缓存里那一份（got=%+v want=%p）：这条链路不该依赖数据库", got, want)
	}
	if got.Key != "redteam" {
		t.Fatalf("注入的 Key = %q，want redteam", got.Key)
	}
}

// TestProfileRuntimeExecContextKeepsSameProfileCache：档位没改时照旧注入缓存（收窄不能误伤）。
func TestProfileRuntimeExecContextKeepsSameProfileCache(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	task := newProfileContextTask(t, m, e, "redteam", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热缓存: %v", err)
	}
	first := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID))
	if first == nil || first.Key != "redteam" {
		t.Fatalf("档位未变时应注入缓存 redteam，got %+v", first)
	}
	again := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID))
	if again != first {
		t.Fatalf("档位未变时缓存应照旧注入同一指针：first=%p again=%p", first, again)
	}
}

// TestProfileRuntimeExecContextInjectsCacheAndStartGateRefusesBrokenSnapshot：回退读库核对后
// 的真实契约分两层——① execContextFor 的缓存注入不读库，换档后它照样交回缓存里那份
// （旧档失效与执行上下文重建归第二段任务 15 的换档钩子，不在这一段解决）；② 真正决定
// 「这一轮能不能跑」的启动判点仍是严格的：换档 + 快照损坏时 Run 被拒（缓存档位名与库里
// 不一致，不允许用旧档兜底），任务不启动。
func TestProfileRuntimeExecContextInjectsCacheAndStartGateRefusesBrokenSnapshot(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	task := newProfileContextTask(t, m, e, "general", "standard")
	if _, err := profileRuntimeForTask(m.pg, task); err != nil {
		t.Fatalf("预热 general 缓存: %v", err)
	}
	if stale := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID)); stale == nil || stale.Key != "general" {
		t.Fatalf("前置不成立：缓存写入后应注入 general，got %+v", stale)
	}
	if _, err := m.pg.Exec(`UPDATE tasks SET profile='redteam', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}
	// ① 注入链不读库：缓存里有就照原样交回（旧档的失效不在这里做）。
	if got := taskprofile.RuntimeFrom(e.execContextFor(context.Background(), task.ID)); got == nil || got.Key != "general" {
		t.Fatalf("execContextFor 应原样交回缓存里那份 general，got %+v", got)
	}
	// ② 启动判点严格：换档 + 快照损坏时不许用旧档兜底，Run 拒绝启动。
	e.Run(context.Background(), task)
	if e.Started(task.ID) {
		t.Fatal("换档且快照损坏的任务仍被启动（拒绝启动没生效）")
	}
}

func mustParseTaskID(t *testing.T, id string) int64 {
	t.Helper()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		t.Fatalf("任务 id %q 不可解析: %v", id, err)
	}
	return n
}
