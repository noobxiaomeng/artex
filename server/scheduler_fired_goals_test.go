package server

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// snapshotSchedState 记住 scheduler_state 里某个键的原值（含「不存在」），用例结束后还原。
// 隔离库是共享的：fired_goals 是全局键，留脏值会让别家用例的 fireGoals 直接跳过目标。
func snapshotSchedState(t *testing.T, pg *db.DB, key string) {
	t.Helper()
	old, err := pg.GetSchedState(key)
	if err != nil {
		t.Fatalf("读 scheduler_state %s: %v", key, err)
	}
	had := old != ""

	t.Cleanup(func() {
		if had {
			_ = pg.SetSchedState(key, old)
			return
		}
		_, _ = pg.Exec(`DELETE FROM scheduler_state WHERE key=$1`, key)
	})
}

// seedMetGoal 在本用例自己的任务下插一条 state='met' 的 goal 节点，返回节点 id。
func seedMetGoal(t *testing.T, m *Manager, task *Task, text string) int64 {
	t.Helper()
	payload, _ := json.Marshal(map[string]any{"text": text})
	var id int64
	if err := m.pg.QueryRow(`INSERT INTO exploration_nodes(exploration_id, kind, payload, state)
VALUES ($1,'goal',$2,'met') RETURNING id`, task.ExpID, string(payload)).Scan(&id); err != nil {
		t.Fatalf("插入 met goal: %v", err)
	}
	return id
}

// TestFireGoalsRejectedEnqueueDoesNotPersistGoal 钉住「入队被拒就回滚」是真的回滚：
// 回滚必须把 goal 从已触发集合里删掉，而不是置 false —— saveFiredGoalSet 只序列化键，
// 置 false 的条目照样写进 scheduler_state.fired_goals，读回时一律当成「已触发」，
// 于是「无可用 LLM / 关停窗口」时一次被拒就永久漏发这个目标。
func TestFireGoalsRejectedEnqueueDoesNotPersistGoal(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	snapshotSchedState(t, m.pg, schedKeyFiredGoals)
	task, err := m.CreateTask("fired goal rollback test", "goal rollback", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	goalID := seedMetGoal(t, m, task, "达成一个会被拒绝的目标")

	// 关停窗口：ctx 已取消 → StartTriggeredRun 一律拒绝（不碰 LLM 解析）。
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	s := newAdmissionTestServer(m, nil)
	s.ctx = cancelled
	sc := &Scheduler{s: s, pg: m.pg, startedAt: time.Now()}

	sc.fireGoals([]*db.AgentTrigger{{ID: 1, AgentKey: "worker", Enabled: true, OnGoalMet: true, GoalMessage: "目标触发"}})

	raw, _ := m.pg.GetSchedState(schedKeyFiredGoals)
	var ids []int64
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &ids); err != nil {
			t.Fatalf("fired_goals 不是 JSON 数组：%q (%v)", raw, err)
		}
	}
	for _, id := range ids {
		if id == goalID {
			t.Fatalf("入队被拒后 goal #%d 仍写进了 fired_goals（%q）：下次 tick 读回会当成已触发，这个目标永久漏发", goalID, raw)
		}
	}
	if sc.firedGoalSet()[goalID] {
		t.Fatalf("入队被拒后内存里的已触发集合仍含 goal #%d", goalID)
	}
}

// TestFireGoalsRollbackRemovesKeyNotMarksFalse 钉住回滚的写法本身。
//
// 为什么不能只靠行为用例：saveFiredGoalSet 的「跳过 false 条目」是同一处缺陷的第二道防御，
// 它在的时候，回滚写成 `fired[id] = false` 还是 `delete(fired, id)` 落盘结果一样
// （false 条目被跳过），行为上分辨不出来。两层防御各自都可能被单独改回去，所以这里把
// 第一层也钉住：回滚必须是 delete，落盘那侧必须是 skip-false。
func TestFireGoalsRollbackRemovesKeyNotMarksFalse(t *testing.T) {
	src, err := os.ReadFile("scheduler.go")
	if err != nil {
		t.Fatalf("读 scheduler.go：%v", err)
	}
	body := string(src)
	if !strings.Contains(body, "delete(fired, e.NodeID)") {
		t.Fatalf("fireGoals 的回滚必须 delete(fired, e.NodeID)：只把值改成 false 的话键仍在 map 里，\nsaveFiredGoalSet 只遍历键 → 这个目标被永久记成「已触发」")
	}
	if strings.Contains(body, "fired[e.NodeID] = false") {
		t.Fatalf("fireGoals 的回滚不能退回 `fired[e.NodeID] = false`（键仍留在 map 里）")
	}
	if !strings.Contains(body, "if !on {") {
		t.Fatalf("saveFiredGoalSet 必须跳过未标记的条目（if !on { continue }）")
	}
}

// TestSaveFiredGoalSetSkipsUnmarkedGoals 是第二道防御：即使调用方把 false 条目留在 map 里，
// 落盘也只写真正标记为已触发的 id。
func TestSaveFiredGoalSetSkipsUnmarkedGoals(t *testing.T) {
	m := newTestManager(t, t.TempDir())
	snapshotSchedState(t, m.pg, schedKeyFiredGoals)
	sc := &Scheduler{s: newAdmissionTestServer(m, nil), pg: m.pg}

	sc.saveFiredGoalSet(map[int64]bool{900001: false, 900002: true})

	raw, _ := m.pg.GetSchedState(schedKeyFiredGoals)
	var ids []int64
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		t.Fatalf("fired_goals 不是 JSON 数组：%q (%v)", raw, err)
	}
	got := map[int64]bool{}
	for _, id := range ids {
		got[id] = true
	}
	if got[900001] {
		t.Fatalf("置 false 的 goal 900001 不该落盘：%q", raw)
	}
	if !got[900002] {
		t.Fatalf("已标记的 goal 900002 应该落盘：%q", raw)
	}
}
