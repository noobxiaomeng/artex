package server

import (
	"context"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// deepenFixture 造一个带 finding 节点的任务 + 一个能跑 dispatchDeepen 的 Server。
// 引擎用空桩（不会真起 planner/worker），admission 走真实路径。
func deepenFixture(t *testing.T) (*Server, *db.DBFinding, *Task) {
	t.Helper()
	m := newTestManager(t, t.TempDir())
	task, err := m.CreateTask("dispatchDeepen 守卫测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.pg.DeleteTask(tid) })

	es := m.pg.Exploration(task.ExpID)
	nodeID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "x", "name": "SQL注入"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := m.pg.AddFinding(tid, nodeID, "SQL注入", "SQL注入", "high", "摘要", "证据", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	f, err := m.pg.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	t.Cleanup(func() {
		_, _ = m.pg.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid)
	})

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	e := NewEngine(m)
	// 引擎本体用空桩：自动深挖只验证「该不该派、派没派」，不真起 agent 循环。
	s := &Server{m: m, engine: e, ctx: ctx, engineRun: func(context.Context, *Task) {}}
	return s, f, task
}

// 自动深挖不得复活用户手动暂停的任务：admitTask 的 admission 会写 paused=false，
// 若不拦截，后台裁决会在用户暂停后把任务拉回运行。
func TestDispatchDeepenDoesNotRevivePausedTask(t *testing.T) {
	s, f, task := deepenFixture(t)
	if err := s.m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetTaskSrcRules(*f.TaskID, "规则"); err != nil {
		t.Fatal(err)
	}
	before, ok := s.m.Task(task.ID)
	if !ok || !before.Paused {
		t.Fatalf("夹具：任务应为暂停态，实际 %+v", before)
	}

	s.dispatchDeepen(f.ID, f, "影响成立")

	// 没有创建深挖意图。
	intents, err := task.Store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("暂停任务不应创建深挖意图，实际 %d 条", len(intents))
	}
	// 任务的暂停态没被 admission 改掉。
	after, ok := s.m.Task(task.ID)
	if !ok {
		t.Fatal("任务不见了")
	}
	if !after.Paused {
		t.Fatal("自动深挖把用户暂停的任务复活了（paused 被清掉）")
	}
	// 库里也没被写成 paused=false。
	var paused bool
	if err := s.m.pg.QueryRow(`SELECT paused FROM tasks WHERE id=$1`, *f.TaskID).Scan(&paused); err != nil {
		t.Fatal(err)
	}
	if !paused {
		t.Fatal("自动深挖把库里的任务写成了 paused=false")
	}
}

// 准入失败必须回滚刚建的深挖意图：否则库里留下一条永远 open 的意图，规划者会反复
// 领一条已判定不可执行的任务。这里让 admitTask 的 CAS（WHERE status=$expected）
// 撞不上——先把库里状态改成终态，内存里的旧 Task 仍以为自己活着。
func TestDispatchDeepenRollsBackIntentWhenAdmissionFails(t *testing.T) {
	s, f, task := deepenFixture(t)
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.Exec(`UPDATE tasks SET status='done' WHERE id=$1`, tid); err != nil {
		t.Fatal(err)
	}

	s.dispatchDeepen(f.ID, f, "影响成立")

	// 回滚：不留下 open 意图。
	intents, err := task.Store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 0 {
		t.Fatalf("准入失败后不应留下深挖意图，实际 %d 条（%v）", len(intents), intents)
	}
	// 回滚：连带删掉那条 activity（它的 node FK 会悬空）。
	var activity int
	if err := s.m.pg.QueryRow(`SELECT count(*) FROM activity WHERE exploration_id=$1 AND node_id IS NOT NULL AND summary LIKE 'vuln_dispatcher%'`,
		task.ExpID).Scan(&activity); err != nil {
		t.Fatal(err)
	}
	if activity != 0 {
		t.Fatalf("准入失败后不应留下派发 activity，实际 %d 条", activity)
	}
	// 库里的终态没有被准入写成 running。
	var status string
	var paused bool
	if err := s.m.pg.QueryRow(`SELECT status, paused FROM tasks WHERE id=$1`, tid).Scan(&status, &paused); err != nil {
		t.Fatal(err)
	}
	if status != "done" {
		t.Fatalf("准入失败不应改任务状态，实际 %q", status)
	}
}

// 未暂停的任务：正常创建深挖意图并走准入。
func TestDispatchDeepenCreatesIntentForRunningTask(t *testing.T) {
	s, f, task := deepenFixture(t)
	// 让引擎认为任务「已在跑」：这样 admission 只做 wake-up，不会真起循环。
	s.engine.started.Store(task.ID, true)
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) {
		return new(agent.Planner), new(agent.Worker)
	})

	s.dispatchDeepen(f.ID, f, "影响成立")

	intents, err := task.Store.ListByKind(db.KindIntent, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(intents) != 1 {
		t.Fatalf("应创建 1 条深挖意图，实际 %d 条", len(intents))
	}
	edges, err := task.Store.EdgesTouching([]int64{*f.NodeID})
	if err != nil {
		t.Fatal(err)
	}
	var derived bool
	for _, e := range edges {
		if e.From == *f.NodeID && e.Rel == db.RelDerivedFrom && e.To == intents[0].ID {
			derived = true
		}
	}
	if !derived {
		t.Fatalf("深挖意图应挂在 finding 节点的 derived_from 边上：%+v", edges)
	}
}
