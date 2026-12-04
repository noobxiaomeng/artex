package server

import (
	"context"
	"iter"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/norma/llm"
)

// 回归守卫：首跑任务是 status='created' 的常态，不是「未准入」的例外。
//
// 准入不改状态（server/goals.go 的准入判决只对终态重跑写 running——就是那句
// `if wasTerminal` 里的赋值，其余一律取原状态；非测试代码里写 running 的也只有这一处），
// 所以一条首次运行的任务从建好到关停
// 一直是 created。隔离库 1794 条任务里 created 1177 / done 579 / failed 38 / running 0
// 就是这条事实的量化面；生产库 #18 状态 created、累计运行 79309 秒。
//
// 因此 restoreTaskRuntimes 的第二个循环只排除「排队」和「终态」：created 未暂停的任务
// 必须恢复出运行时，否则每次重启之后所有首跑任务都不再有循环——applyLLM 末尾靠
// Notify 唤醒任务，没有循环就没有可唤醒的对象；界面显示「已创建」，又因为没暂停，
// 点「继续」会被准入闸门拒掉，报错原文是「仅已暂停的任务可以继续」
// （server/goals.go 的 admitTaskWhenScheduledWithGenerationChecked）。
//
// 判据只有一条：恢复之后引擎里必须有它的循环。恢复路径一旦又被改成跳过 created，
// 这条必须变红。状态不在这里断言——无目标任务恢复后由 goalless 分支收尾是既有语义
// （server/engine.go 的 plannerLoop 里的 goalless 分支）。
func TestRestoreTaskRuntimesRestoresFirstRunTask(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	// 生产形态：任务行已在库里、Manager 内存里还没有它——这正是重启现场的边界。
	taskID := newRestartPendingTaskRow(t, m, e)
	if row := dbTaskRow(t, m, taskID); row.Status != "created" || row.Paused || row.Queued {
		t.Fatalf("前置不成立：首跑任务应为 created 且未暂停未排队，实际 status=%q paused=%v queued=%v",
			row.Status, row.Paused, row.Queued)
	}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := failOpenServer(m, e)
	s.ctx = ctx
	restoreOwnedTasksOnly(t, s, e, taskID)

	if !waitForRestoreCondition(3*time.Second, func() bool { return e.Started(taskID) }) {
		t.Fatalf("status='created' 且未暂停的首跑任务没有被 restoreTaskRuntimes 恢复出循环：重启后它永远不会再跑，"+
			"且因为没暂停也点不了「继续」（任务 %s）", taskID)
	}
}

// 恢复边界守卫（评审 #5 / C 项）：库里已有别家任务时，恢复路径只碰本用例自建的任务。
//
// 隔离库是共享的，前置条件就是「库里可能已有许多别的任务」——这不是清空全库的理由。
// 恢复路径有两处会写到别人家：ResetRunningIntents（把残留 running 意图改回 open）与
// 第二循环（给每条非终态任务起循环）。本用例在库里造一条**不属于本用例**的任务并把它
// 的意图置成 running，然后走生产恢复入口：
//   - 本用例自己的任务必须被恢复出循环（对照组，证明恢复入口真的跑了）；
//   - 别家任务的意图必须仍是 running（一个字节都没被改写）；
//   - 别家任务在引擎里不许有循环、也不许注册运行时。
//
// 去掉 restoreOwnedTasksOnly 的夹边界（直接调 s.restoreTaskRuntimes()）时，前两条断言
// 中「意图仍是 running」会立刻红：LoadExisting 装进那条任务、ResetRunningIntents 把它
// 的 running 改回 open。这就是本用例的判别力。
func TestRestoreTaskRuntimesLeavesForeignTaskIntentsAlone(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)

	// 别家任务：行在库里，Manager 内存里没有它（重启现场）。意图先认领成 running，
	// 模拟「上个进程崩在 worker 里」的残留。
	foreignPt, err := m.pg.CreateTaskWithOptions("别家任务", "不属于本用例", db.TaskCreateOptions{
		Profile: "general",
		Stance:  "standard",
	})
	if err != nil {
		t.Fatalf("创建别家任务行: %v", err)
	}
	foreignID := strconv.FormatInt(foreignPt.ID, 10)
	foreignStore := m.pg.Exploration(foreignPt.ExplorationID)
	intentID, err := foreignStore.AddIntent(map[string]any{"summary": "别家的运行中意图"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("给别家任务挂意图: %v", err)
	}
	if ok, err := foreignStore.ClaimIntent(intentID, "other-worker"); err != nil || !ok {
		t.Fatalf("认领别家意图: ok=%v err=%v", ok, err)
	}
	t.Cleanup(func() {
		if _, err := m.DeleteTask(foreignID, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理别家任务 %s: %v", foreignID, err)
		}
	})

	// 本用例自己的任务：同样是重启现场（行在库里、内存里没有）。
	ownID := newRestartPendingTaskRow(t, m, e)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := failOpenServer(m, e)
	s.ctx = ctx
	restoreOwnedTasksOnly(t, s, e, ownID)

	// 对照组：恢复入口真的跑了。
	if !waitForRestoreCondition(3*time.Second, func() bool { return e.Started(ownID) }) {
		t.Fatalf("本用例的任务 %s 没有被恢复出循环：恢复入口没跑，后面的「没碰别家」不可信", ownID)
	}

	// 主线断言：别家任务的 running 意图原样保留。
	node, err := foreignStore.GetNode(intentID)
	if err != nil || node == nil {
		t.Fatalf("读别家意图 %d: %+v %v", intentID, node, err)
	}
	if node.State != "running" {
		t.Fatalf("恢复路径把不属于本用例的任务 %s 的意图 %d 改成了 %q（应为 running）："+
			"恢复边界没有夹住，别的用例的数据被本用例改写了", foreignID, intentID, node.State)
	}

	// 别家任务不许被起循环或注册运行时。
	if e.Started(foreignID) {
		t.Fatalf("恢复路径给不属于本用例的任务 %s 起了循环：恢复边界没有夹住", foreignID)
	}
	e.runtimeMu.Lock()
	_, live := e.runtimes[foreignID]
	e.runtimeMu.Unlock()
	if live {
		t.Fatalf("恢复路径给不属于本用例的任务 %s 注册了运行时：恢复边界没有夹住", foreignID)
	}
}

// 配对守卫：已暂停的首跑任务恢复之后必须仍是暂停，状态仍是 created。
// 暂停是「用户停在这里」的意图，恢复路径不许把它当成可跑任务推进
// （首轮规划/goalless 收尾都不该发生在暂停任务身上）。
//
// 这条必须有判别力：plannerLoop 的暂停闸门在 snapshotFor 之后（server/engine.go
// 的 plannerLoop：先取 planner，再判 IsPaused），所以只装 engine、不装 resolver 时，
// planner == nil 会让每轮在闸门之前就 return——恢复路径真把暂停屏障撤掉了也照样绿。
// 这里给 Engine 装一个会记账的 resolver（只对本用例的两条任务返回真 planner/worker，
// planner 的 provider 记账每轮规划），于是 planner 拿得到不再是唯一的早退原因，
// 被断言的事实是：两条任务的循环都恢复出来了（started 且 resolver 被调用过），
// 已暂停那条始终没有推进出一轮规划（provider 一次也没被调），而对照那条撤掉屏障后
// 立刻推进了规划。
//
// 对照组证明桩是活的：另起一条同样从库内行恢复出来、同样已暂停的任务，走正常恢复路径
// （restoreTaskRuntimes）之后调用 e.Resume 撤掉屏障，同样的等待窗口内它必须落下
// resolver 调用与一轮真实的规划（provider 被调用）。
func TestRestoreTaskRuntimesKeepsPausedFirstRunTaskPaused(t *testing.T) {
	m := profileContextTestManager(t)
	e := NewEngine(m)
	probe := installRestoreRoundProbe(t, e)

	// 两条任务都按重启现场建：库里已有行、Manager 内存里还没有它，且都已暂停。
	pausedID := newRestartPendingTaskRow(t, m, e)
	seedRestoreGoal(t, m, pausedID)
	pauseRestartTaskRow(t, m, pausedID)

	controlID := newRestartPendingTaskRow(t, m, e)
	seedRestoreGoal(t, m, controlID)
	pauseRestartTaskRow(t, m, controlID)

	probe.track(pausedID, controlID)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	s := failOpenServer(m, e)
	s.ctx = ctx
	restoreOwnedTasksOnly(t, s, e, pausedID, controlID)

	// 前置：两条任务的循环都必须真的被恢复出来了。没有循环的话「没有推进」是
	// 平凡成立，测不出恢复路径撤屏障这种回归。
	for _, id := range []string{pausedID, controlID} {
		if !waitForRestoreCondition(3*time.Second, func() bool { return e.Started(id) }) {
			t.Fatalf("前置不成立：已暂停任务的循环没有被恢复出来（任务 %s），本用例无从判定闸门", id)
		}
	}

	// 对照组：撤掉屏障（按「继续」的落库 + Engine.Resume 清内存屏障）之后，同一套
	// 恢复出来的循环必须推进出一轮规划。
	control, ok := m.Task(controlID)
	if !ok || control == nil {
		t.Fatalf("对照任务 %s 不在 Manager 内存里", controlID)
	}
	if err := m.SetTaskPaused(controlID, false); err != nil {
		t.Fatalf("取消对照任务的持久暂停: %v", err)
	}
	e.Resume(control)

	if !waitForRestoreCondition(6*time.Second, func() bool { return probe.plannerRounds(controlID) > 0 }) {
		t.Fatalf("对照组不成立：撤掉暂停屏障后，恢复出来的循环在 6s 内没有推进出一轮规划"+
			"（resolver 调用 %d 次、provider 调用 %d 次）——桩没被打活，本用例的「没有推进」不可信",
			probe.resolverCalls(controlID), probe.plannerRounds(controlID))
	}

	// 已暂停任务：循环是活的（started，且它的循环调用过 resolver 并拿到了 planner），
	// 但对照组都跑完一轮之后仍然没有推进出一轮规划。plannerLoop 的暂停闸门在
	// snapshotFor 之后，所以这正说明屏障还在挡着，而不是「没有循环」或「planner 拿不到」。
	if calls := probe.resolverCalls(pausedID); calls == 0 {
		t.Fatalf("前置不成立：已暂停任务的循环没有调用过 resolver（任务 %s），无法判定闸门位置", pausedID)
	}
	if rounds := probe.plannerRounds(pausedID); rounds != 0 {
		t.Fatalf("已暂停的首跑任务在恢复之后被推进了 %d 轮规划（暂停屏障被恢复路径撤掉了）", rounds)
	}
	// 再给一个窗口：若屏障真的被撤掉，它的第一轮会和对照组的并发启动，这里会抓到。
	if waitForRestoreCondition(1500*time.Millisecond, func() bool { return probe.plannerRounds(pausedID) > 0 }) {
		t.Fatalf("已暂停的首跑任务在恢复之后被推进了 %d 轮规划（暂停屏障被恢复路径撤掉了）",
			probe.plannerRounds(pausedID))
	}
	if !e.IsPaused(pausedID) {
		t.Fatal("已暂停的首跑任务在恢复之后不再是暂停（暂停屏障被恢复路径撤掉了）")
	}
	if got := m.TaskStatus(pausedID); got != "created" {
		t.Fatalf("已暂停的首跑任务在恢复之后状态被推进成 %q（暂停任务不该被恢复路径启动）", got)
	}
}

// restoreRoundProbe 按任务记账：resolver 被调用次数 + planner 真实规划轮次数。
// 同一个 Engine 上跑两条任务，所以必须按任务分别记；读数与后台 goroutine 的写
// 可能并发，全部走锁。
type restoreRoundProbe struct {
	mu           sync.Mutex
	resolveCalls map[string]int
	planRounds   map[string]int
	tracked      map[string]bool
}

// track 声明本用例关心的任务；其余任务 resolver 一律返回 nil,nil（隔离库里别的任务
// 不参与本用例的判定）。
func (p *restoreRoundProbe) track(taskIDs ...string) {
	p.mu.Lock()
	for _, id := range taskIDs {
		p.tracked[id] = true
	}
	p.mu.Unlock()
}

func (p *restoreRoundProbe) tracks(taskID string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.tracked[taskID]
}

func (p *restoreRoundProbe) resolverCalled(taskID string) {
	p.mu.Lock()
	p.resolveCalls[taskID]++
	p.mu.Unlock()
}

func (p *restoreRoundProbe) plannerRound(taskID string) {
	p.mu.Lock()
	p.planRounds[taskID]++
	p.mu.Unlock()
}

func (p *restoreRoundProbe) resolverCalls(taskID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.resolveCalls[taskID]
}

func (p *restoreRoundProbe) plannerRounds(taskID string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.planRounds[taskID]
}

// restoreRoundProvider 是假 provider：每收到一次模型请求就记账一次。planner 的记账
// 回调按任务绑定，所以「某个任务推进了几轮规划」是从模型请求上读出来的真值。
type restoreRoundProvider struct {
	onRequest func()
}

func (p restoreRoundProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		if p.onRequest != nil {
			p.onRequest()
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "本轮没有可派发的新方向。"}, nil) {
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: "end_turn"}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p restoreRoundProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	for _, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("done")}}, "end_turn", llm.Usage{}, nil
}

// installRestoreRoundProbe 给 Engine 装会记账的 authoritative resolver：只对 track 过的
// 任务返回 planner/worker，其余任务照旧返回 nil,nil——隔离库是共享的，LoadExisting 会把
// 全部历史任务装进 Manager，restoreTaskRuntimes 又会给每条非终态任务起循环；不加这一层，
// 这些任务会一起去打假 provider，既有噪声又会拖慢用例。
func installRestoreRoundProbe(t *testing.T, e *Engine) *restoreRoundProbe {
	t.Helper()
	workDir := t.TempDir()
	probe := &restoreRoundProbe{resolveCalls: map[string]int{}, planRounds: map[string]int{}, tracked: map[string]bool{}}
	var mu sync.Mutex
	planners := map[string]*agent.Planner{}
	workers := map[string]*agent.Worker{}
	resolver := func(task *Task) (*agent.Planner, *agent.Worker) {
		if task == nil || !probe.tracks(task.ID) {
			return nil, nil
		}
		probe.resolverCalled(task.ID)
		mu.Lock()
		defer mu.Unlock()
		p := planners[task.ID]
		if p == nil {
			p = agent.NewPlanner(restoreRoundProvider{onRequest: func() { probe.plannerRound(task.ID) }},
				"restore-probe", workDir, nil, 0, 3)
			planners[task.ID] = p
		}
		w := workers[task.ID]
		if w == nil {
			w = agent.NewWorker(restoreRoundProvider{}, "restore-probe", workDir, nil, 0, 3)
			workers[task.ID] = w
		}
		return p, w
	}
	e.SetAuthoritativeAgentResolver(resolver)
	return probe
}

// restoreOwnedTasksOnly 跑生产的恢复入口 restoreTaskRuntimes，但把作用域夹到本用例
// 自建的那几条任务上。
//
// 为什么必须夹：隔离库是共享的，LoadExisting 会把库里所有未删除的任务装进 Manager，
// 恢复路径随即给每条非终态任务起 deadline 协调器、清残留 running 意图、并（经第二循环）
// 起 planner/worker 循环。库里现有 2000 多条任务、其中 1300 多条是别的用例/历史留下的
// created 态行，本用例既不该改写它们的意图状态，也不该替它们起循环——而清理只删自己
// 建的行，被改写的别人家的任务就留成了跨用例污染。清空全库不是选项（前置条件就是
// 「库里可能已有许多别家任务」）。
//
// 夹法是「在内存里先把别家任务摆成已终态」，不是改生产语义，也不是动别家的行：
//   - LoadExisting 只装「不在 Manager 里」的行，所以预置之后恢复路径不会再遍历它们
//     → 不重置它们的 running 意图、不起 deadline 协调器；
//   - 第二循环与 reconcileConcurrency 都跳过终态任务 → 不给它们起循环、不入队；
//   - 恢复路径顺带启动的调试调度器（go newScheduler(s).Run）按 id 从 Manager 里取任务，
//     取到的也是这份已终态视图 → 日历窗口不会去暂停/恢复别家任务。
//
// 预置视图只活在 Manager 内存里，一个字节都不写库；本用例结束时把它们连同引擎状态
// 一起摘掉。
func restoreOwnedTasksOnly(t *testing.T, s *Server, e *Engine, owned ...string) {
	t.Helper()
	ownedSet := map[string]bool{}
	for _, id := range owned {
		ownedSet[id] = true
	}

	rows, err := s.m.pg.ListTasks()
	if err != nil {
		t.Fatalf("列出库内任务以夹住恢复边界: %v", err)
	}
	foreign := []string{}
	s.m.mu.Lock()
	for _, row := range rows {
		id := strconv.FormatInt(row.ID, 10)
		if ownedSet[id] {
			continue // 留给生产恢复路径自己装，这才是重启现场的边界
		}
		if _, ok := s.m.tasks[id]; ok {
			continue
		}
		// 只改内存副本的展示态，库里的行保持原样。
		row.Status = "done"
		row.Queued = false
		row.Paused = true
		s.m.tasks[id] = taskFromPG(row, s.m.pg.Exploration(row.ExplorationID), s.m.interceptor, s.m.pg, s.m.scopeSource())
		foreign = append(foreign, id)
	}
	s.m.mu.Unlock()

	s.restoreTaskRuntimes()

	// 判别力：恢复路径若没被夹住，第二循环会给库里每一条非终态任务起循环（隔离库现在
	// 有 1300 多条别家的 created 行），deadline 协调器也会为它们注册运行时。所以
	// 「别家任务在引擎里既没有循环、也没有运行时」这条断言在没夹边界时会红。
	for _, id := range foreign {
		if e.Started(id) {
			t.Fatalf("恢复路径给不属于本用例的任务 %s 起了循环：恢复边界没有夹住，"+
				"别的用例的数据被本用例改写了", id)
		}
		e.runtimeMu.Lock()
		_, live := e.runtimes[id]
		e.runtimeMu.Unlock()
		if live {
			t.Fatalf("恢复路径给不属于本用例的任务 %s 注册了运行时：恢复边界没有夹住", id)
		}
	}

	t.Cleanup(func() {
		for _, id := range foreign {
			e.StopTask(id)
			s.m.mu.Lock()
			delete(s.m.tasks, id)
			s.m.mu.Unlock()
		}
	})
}

// newRestartPendingTaskRow 只往库里插一条首跑任务行，不经过 m.CreateTaskWithOptions——
// 那条路径会同时写进 Manager 内存，restoreTaskRuntimes 的 LoadExisting 就再也看不到它，
// 测到的也就不是重启现场的边界。清理顺序：先注册删行、后注册停引擎，StopTask 先跑。
func newRestartPendingTaskRow(t *testing.T, m *Manager, e *Engine) string {
	t.Helper()
	pt, err := m.pg.CreateTaskWithOptions("重启恢复", "验证首跑任务恢复出运行时", db.TaskCreateOptions{
		Profile: "general",
		Stance:  "standard",
	})
	if err != nil {
		t.Fatalf("创建任务行: %v", err)
	}
	id := strconv.FormatInt(pt.ID, 10)
	t.Cleanup(func() {
		lastProfileRuntime.Delete(id)
		if _, err := m.DeleteTask(id, DeleteTaskOptions{}); err != nil {
			t.Errorf("清理任务 %s: %v", id, err)
		}
	})
	if e != nil {
		t.Cleanup(func() { e.StopTask(id) })
	}
	return id
}

// seedRestoreGoal 给任务挂一个 open 目标：plannerLoop 只在「有 open 目标」时才继续往下
// 走到 planner.Plan（无目标会先落进 goalless 分支并直接 return），没有它对照组永远打不到
// provider，「桩是活的」就没法证明。
func seedRestoreGoal(t *testing.T, m *Manager, taskID string) {
	t.Helper()
	row := dbTaskRow(t, m, taskID)
	if _, err := m.pg.Exploration(row.ExplorationID).AddGoal(map[string]any{"text": "重启恢复后继续验证"}, "human"); err != nil {
		t.Fatalf("给任务 %s 挂目标: %v", taskID, err)
	}
}

// pauseRestartTaskRow 按重启现场把库内任务行标成暂停，并核对前置：status=created 且
// paused=true。恢复路径读的就是这一行（生命周期快照来自库内行）。
func pauseRestartTaskRow(t *testing.T, m *Manager, taskID string) {
	t.Helper()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.pg.SetPaused(id, true); err != nil {
		t.Fatalf("暂停任务 %s: %v", taskID, err)
	}
	if row := dbTaskRow(t, m, taskID); row.Status != "created" || !row.Paused {
		t.Fatalf("前置不成立：任务 %s 应为 created 且已暂停，实际 status=%q paused=%v",
			taskID, row.Status, row.Paused)
	}
}

// dbTaskRow 读库里的任务行：前置断言用库内真值，避免和内存快照互相印证。
func dbTaskRow(t *testing.T, m *Manager, taskID string) *db.Task {
	t.Helper()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	row, err := m.pg.GetTask(id)
	if err != nil {
		t.Fatalf("读任务行 %s: %v", taskID, err)
	}
	if row == nil {
		t.Fatalf("任务 %s 不在库里", taskID)
	}
	return row
}

func waitForRestoreCondition(timeout time.Duration, cond func() bool) bool {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return true
		}
		time.Sleep(25 * time.Millisecond)
	}
	return cond()
}
