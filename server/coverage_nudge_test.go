package server

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// nudgeTask 建一个任务：范围内有 assets 个根域名资产（都没测过 → 矩阵里全是缺口），另有 doneIntents
// 条已结束、不锚资产的意图（只用来过「意图太少不谈缺口」那道线，不影响覆盖）。
func nudgeTask(t *testing.T, name string, assets, doneIntents int) (*Engine, *Task, int64) {
	t.Helper()
	m, task, id := newIdleTask(t, name)
	m.tasks[task.ID] = task // 与其他引擎用例一样：把任务登记进管理器的内存表
	nudgePopulate(t, m, task, assets, doneIntents)
	return NewEngine(m), task, id
}

func nudgePopulate(t *testing.T, m *Manager, task *Task, assets, doneIntents int) {
	t.Helper()
	id, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	store := m.Assets()
	for i := range assets {
		assetID, err := store.UpsertRootDomain(db.UpsertRootDomainReq{
			Domain: fmt.Sprintf("cov-nudge-%s-%d.test", task.ID, i), TaskID: id,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = store.DeleteByIDs([]int64{assetID}) })
	}
	for range doneIntents {
		intentID, err := task.Store.AddIntent(map[string]any{"summary": "整理已收集到的信息"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := task.Store.SetIntentState(intentID, "done"); err != nil {
			t.Fatal(err)
		}
	}
}

// woke 取走并报告规划者的唤醒信号（有则 true）。
func woke(task *Task) bool {
	select {
	case <-task.notify:
		return true
	default:
		return false
	}
}

// 提醒正文要让规划者不用再查就知道是哪一格、几个资产、长什么样、该做什么。
func TestCoverageNudgeMessage(t *testing.T) {
	msg := coverageNudgeMessage(&agent.CoverageGap{
		Dimension: "authz", Label: "越权", AssetType: "endpoint", Untested: 4,
		Samples: []string{"a.test/api/users", "b.test/orders"},
	})
	for _, want := range []string{"endpoint 类资产有 4 个还没测过【越权】", "a.test/api/users、b.test/orders", "派 1 条意图", "summary 写清目标、工具与判据", "不适用", "不再提醒"} {
		if !strings.Contains(msg, want) {
			t.Errorf("提醒正文应包含 %q，实际：%s", want, msg)
		}
	}
	if msg2 := coverageNudgeMessage(&agent.CoverageGap{Dimension: "rce", Label: "命令执行", AssetType: "service", Untested: 2}); !strings.Contains(msg2, "list_untested_assets") {
		t.Errorf("没有样本时告诉规划者去哪取样本，实际：%s", msg2)
	}
}

// 意图排空时催分数最高的缺口并立刻唤醒规划者；两次提醒有间隔；同一格 6 小时内不重复；
// 还有意图在跑时只排队、不额外唤醒。
func TestNudgeCoverageGaps(t *testing.T) {
	now := time.Now()
	e, task, _ := nudgeTask(t, "coverage nudge", 3, 5)

	gap := e.nudgeCoverageGaps(task, now)
	if gap == nil || gap.AssetType != "root_domain" || gap.Dimension != "authz" || gap.Untested != 3 {
		t.Fatalf("意图排空时应点名分数最高的缺口（根域名 × 越权，3 个未测），实际 %+v", gap)
	}
	if evs := task.drainTriggers(); len(evs) != 1 || evs[0].Kind != "coverage_gap" || !strings.Contains(evs[0].Detail, "3 个还没测过【越权】") {
		t.Fatalf("应给下一轮留一条覆盖缺口提醒：%+v", evs)
	}
	if !woke(task) {
		t.Fatal("没有意图在跑：应立刻唤醒规划者，不等心跳")
	}

	if e.nudgeCoverageGaps(task, now.Add(time.Minute)) != nil || len(task.drainTriggers()) != 0 || woke(task) {
		t.Fatal("一个任务两次提醒之间至少隔一个间隔")
	}
	if gap = e.nudgeCoverageGaps(task, now.Add(coverageNudgePacing)); gap == nil || gap.Dimension != "injection" {
		t.Fatalf("过了间隔应催下一个格子（注入），实际 %+v", gap)
	}
	task.drainTriggers()
	if !woke(task) {
		t.Fatal("第二次提醒同样应立刻唤醒")
	}
	if gap = e.nudgeCoverageGaps(task, now.Add(coverageNudgePacing).Add(coverageNudgeCellThrottle)); gap == nil || gap.Dimension != "authz" {
		t.Fatalf("同一格过了 6 小时可以再催，实际 %+v", gap)
	}
	task.drainTriggers()
	if !woke(task) {
		t.Fatal("第三次提醒同样应立刻唤醒")
	}

	// 还有意图在跑：下一轮本来就会来，提醒只排队、不多买一轮规划。
	if _, err := task.Store.AddIntent(map[string]any{"summary": "继续整理信息"}, 5, nil, "planner"); err != nil {
		t.Fatal(err)
	}
	busyAt := now.Add(2 * coverageNudgePacing).Add(coverageNudgeCellThrottle)
	if gap = e.nudgeCoverageGaps(task, busyAt); gap == nil {
		t.Fatal("有意图在跑时提醒照样排队")
	}
	if woke(task) {
		t.Fatal("有意图在跑时不应额外唤醒规划者")
	}
	if evs := task.drainTriggers(); len(evs) != 1 || evs[0].Kind != "coverage_gap" {
		t.Fatalf("排队的那条提醒应在下一轮被读到：%+v", evs)
	}

	// 到点的任务在收尾，不再催。
	e.deadline.Store(task.ID, busyAt.Unix()+1)
	if e.nudgeCoverageGaps(task, now.Add(3*coverageNudgePacing).Add(coverageNudgeCellThrottle)) != nil {
		t.Fatal("任务已到点：不催")
	}
	e.deadline.Delete(task.ID)

	// 暂停的任务不催。
	e.Pause(task.ID, errors.New("test pause"))
	if e.nudgeCoverageGaps(task, now.Add(4*coverageNudgePacing).Add(coverageNudgeCellThrottle)) != nil {
		t.Fatal("任务暂停：不催")
	}

	// 任务删除后提醒记录一并清掉。
	e.StopTask(task.ID)
	if _, ok := e.coverageNudges.Load(task.ID); ok {
		t.Fatal("StopTask 应清掉这个任务的提醒记录")
	}
}

// 走真实 Engine.Run：一轮规划什么都没派就结束（意图排空）→ 缺口提醒立刻换来第二轮规划，提醒正文
// 在第二轮的输入里；第二轮仍没派 → 间隔挡着，不再连着催。
func TestPlannerLoopNudgesCoverageGapAfterRound(t *testing.T) {
	e, task, _ := nudgeTask(t, "coverage nudge loop", 3, coverageNudgeMinIntents)
	// 没有未了结的目标时规划循环走的是「人工直投」分支，根本不进规划轮。
	if _, err := task.Store.AddGoal(map[string]any{"text": "把范围内的资产都测一遍"}, "human"); err != nil {
		t.Fatal(err)
	}
	provider := &idleRecordingProvider{}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitModelCalls(provider, 2) {
		calls, _ := provider.snapshot()
		t.Fatalf("缺口提醒应立刻换来第二轮规划（2 次模型调用），实际 %d 次", calls)
	}
	time.Sleep(2 * e.debounce) // 第三轮要是来了，这时已经到模型
	calls, inputs := provider.snapshot()
	if calls != 2 {
		t.Fatalf("第二轮仍没派意图时不应连着催（间隔 %s），实际 %d 次模型调用", coverageNudgePacing, calls)
	}
	const want = "系统提醒（覆盖缺口，按它补一条方向）：覆盖缺口提醒：root_domain 类资产有 3 个还没测过【越权】"
	if strings.Contains(inputs[0], "覆盖缺口提醒") || !strings.Contains(inputs[1], want) {
		t.Fatalf("提醒应只出现在第二轮的输入里：第一轮 %v，第二轮 %v", strings.Contains(inputs[0], "覆盖缺口提醒"), strings.Contains(inputs[1], want))
	}
}

// 不该催的情形：意图太少（刚开局）、一个格子只剩一个资产没测、任务的资产覆盖度关着。
func TestNudgeCoverageGapsSkips(t *testing.T) {
	cases := []struct {
		name    string
		assets  int
		intents int
		off     bool
	}{
		{name: "意图太少", assets: 3, intents: coverageNudgeMinIntents - 1},
		{name: "缺口太小", assets: 1, intents: coverageNudgeMinIntents},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, task, _ := nudgeTask(t, "coverage nudge "+tc.name, tc.assets, tc.intents)
			if gap := e.nudgeCoverageGaps(task, time.Now()); gap != nil {
				t.Fatalf("不该催，实际催了 %+v", gap)
			}
			if evs := task.drainTriggers(); len(evs) != 0 || woke(task) {
				t.Fatalf("不该留提醒也不该唤醒：%+v", evs)
			}
		})
	}

	// 资产覆盖度关着的任务：同样的资产与意图，开关一关就不催（随矩阵同一个开关）。
	m, _, _ := newIdleTask(t, "coverage nudge off")
	off := false
	closed, err := m.CreateTaskWithOptions("coverage nudge closed", "goal", db.TaskCreateOptions{CoverageEnabled: &off})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(closed.ID, DeleteTaskOptions{}) })
	m.tasks[closed.ID] = closed
	nudgePopulate(t, m, closed, 3, coverageNudgeMinIntents)
	if gap := NewEngine(m).nudgeCoverageGaps(closed, time.Now()); gap != nil {
		t.Fatalf("资产覆盖度关着的任务不该催，实际 %+v", gap)
	}
}

// 规划这一轮出错（模型不可用）时不催：催了也是再撞一次失败，白白多买一轮。
func TestPlannerLoopDoesNotNudgeAfterFailedRound(t *testing.T) {
	e, task, _ := nudgeTask(t, "coverage nudge failed round", 3, coverageNudgeMinIntents)
	if _, err := task.Store.AddGoal(map[string]any{"text": "把范围内的资产都测一遍"}, "human"); err != nil {
		t.Fatal(err)
	}
	provider := &idleRecordingProvider{script: func(_ int, yield func(llm.StreamEvent, error) bool) {
		yield(llm.StreamEvent{}, errors.New("test planner unavailable"))
	}}
	planner := agent.NewPlanner(provider, "test", t.TempDir(), nil, 0, 1)
	e.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return planner, &agent.Worker{} })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.Run(ctx, task)
	if !waitModelCalls(provider, 1) {
		calls, _ := provider.snapshot()
		t.Fatalf("第一轮规划应请求过模型，实际 %d 次", calls)
	}
	time.Sleep(2 * e.debounce) // 提醒要是换了第二轮，这时已经到模型
	if calls, _ := provider.snapshot(); calls != 1 {
		t.Fatalf("规划出错的那一轮不该催（不该有第二轮），实际 %d 次模型调用", calls)
	}
}

// 提醒记录按任务分开：一个任务刚催过，不挡另一个任务。
func TestNudgeCoverageGapsArePerTask(t *testing.T) {
	m, task, _ := newIdleTask(t, "coverage nudge per task")
	m.tasks[task.ID] = task
	nudgePopulate(t, m, task, 3, coverageNudgeMinIntents)
	other, err := m.CreateTaskWithOptions("coverage nudge other", "goal", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(other.ID, DeleteTaskOptions{}) })
	m.tasks[other.ID] = other
	nudgePopulate(t, m, other, 3, coverageNudgeMinIntents)

	e := NewEngine(m)
	now := time.Now()
	if e.nudgeCoverageGaps(task, now) == nil {
		t.Fatal("第一个任务应被催")
	}
	if e.nudgeCoverageGaps(other, now) == nil {
		t.Fatal("提醒记录按任务分开：另一个任务不该被这一个的间隔挡住")
	}
}
