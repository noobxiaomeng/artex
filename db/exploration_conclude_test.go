package db

import (
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
)

func mustGoal(t *testing.T, es *ExplorationStore, text string) int64 {
	t.Helper()
	id, err := es.AddGoal(map[string]any{"text": text}, "human")
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func nodeState(t *testing.T, es *ExplorationStore, id int64) string {
	t.Helper()
	n, err := es.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("node %d: n=%v err=%v", id, n, err)
	}
	return n.State
}

// mustDone 造一条已经跑完的意图：收束要求任务至少跑过（或停掉）一条意图。
func mustDone(t *testing.T, es *ExplorationStore, summary string) int64 {
	t.Helper()
	id := mustIntent(t, es, summary)
	if err := es.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	return id
}

func hasEdge(edges []Edge, from int64, rel string, to int64) bool {
	for _, e := range edges {
		if e.From == from && e.Rel == rel && e.To == to {
			return true
		}
	}
	return false
}

func concludeStore(t *testing.T) (*DB, *ExplorationStore) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	expID, err := d.CreateExploration("conclude", "收束")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM explorations WHERE id=$1`, expID) })
	return d, d.Exploration(expID)
}

// TestConcludeSettlesOpenWork 收束一次写完三样：未开始的意图 stopped、open 目标 abandoned、
// 结论事实挂在任务起点之下；已 met 的目标与已完成的意图原样不动。
func TestConcludeSettlesOpenWork(t *testing.T) {
	d, es := concludeStore(t)
	origin, err := es.AddNode(KindFact, map[string]any{"summary": "任务起点"}, 0, "origin", "user", nil)
	if err != nil {
		t.Fatal(err)
	}
	openGoal, metGoal := mustGoal(t, es, "找出可利用的高危问题"), mustGoal(t, es, "已经达成的目标")
	if err := es.SetNodeState(metGoal, "met"); err != nil {
		t.Fatal(err)
	}
	open1, open2 := mustIntent(t, es, "未开始 1"), mustIntent(t, es, "未开始 2")
	finished := mustIntent(t, es, "已完成的意图")
	if err := es.SetIntentState(finished, "done"); err != nil {
		t.Fatal(err)
	}

	payload := map[string]any{"summary": "无中高危可行方向：已排除注入", "detail": "登录接口参数化查询", "evidence": "规划器全局研判", "confidence": "inferred"}
	res, err := es.Conclude(payload)
	if err != nil {
		t.Fatal(err)
	}
	if res.StoppedIntents != 2 || res.AbandonedGoals != 1 || res.FactID == 0 {
		t.Fatalf("conclusion=%+v, want 2 stopped / 1 abandoned / a fact", res)
	}
	for _, id := range []int64{open1, open2} {
		if got := nodeState(t, es, id); got != "stopped" {
			t.Errorf("intent %d state=%q, want stopped", id, got)
		}
		// 与 CompareAndSetIntentState 同款：stopped 是终态，盖 completed_at。
		var stamped bool
		if err := d.QueryRow(`SELECT completed_at IS NOT NULL FROM exploration_nodes WHERE id=$1`, id).Scan(&stamped); err != nil || !stamped {
			t.Errorf("intent %d stopped 后 completed_at 没盖：stamped=%v err=%v", id, stamped, err)
		}
	}
	if got := nodeState(t, es, finished); got != "done" {
		t.Errorf("已完成的意图被动了：state=%q", got)
	}
	if got := nodeState(t, es, openGoal); got != "abandoned" {
		t.Errorf("open goal state=%q, want abandoned", got)
	}
	if got := nodeState(t, es, metGoal); got != "met" {
		t.Errorf("已 met 的目标被动了：state=%q", got)
	}

	fact, err := es.GetNode(res.FactID)
	if err != nil || fact == nil {
		t.Fatalf("conclusion fact %d: n=%v err=%v", res.FactID, fact, err)
	}
	if fact.Kind != KindFact || fact.State != "confirmed" || fact.Priority != 5 || fact.Origin != "planner" {
		t.Errorf("conclusion fact = kind %q state %q priority %d origin %q", fact.Kind, fact.State, fact.Priority, fact.Origin)
	}
	var gotPayload map[string]any
	if err := json.Unmarshal(fact.Payload, &gotPayload); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(payload)
	have, _ := json.Marshal(gotPayload)
	if string(want) != string(have) {
		t.Errorf("conclusion fact payload = %s, want %s", have, want)
	}
	edges, err := es.EdgesTouching([]int64{res.FactID})
	if err != nil {
		t.Fatal(err)
	}
	if !hasEdge(edges, origin, RelDerivedFrom, res.FactID) {
		t.Errorf("conclusion fact %d not derived from origin %d: %v", res.FactID, origin, edges)
	}
	if open, err := es.HasOpenGoal(); err != nil || open {
		t.Errorf("收束后还有 open 目标：open=%v err=%v", open, err)
	}
	if active, err := es.HasActiveIntent(); err != nil || active {
		t.Errorf("收束后还有未了结的意图：active=%v err=%v", active, err)
	}
	// 再收一次：已经没有 open 目标可收束。
	if _, err := es.Conclude(payload); !errors.Is(err, ErrConcludeNoOpenGoal) {
		t.Errorf("second conclude err=%v, want ErrConcludeNoOpenGoal", err)
	}
	facts, err := es.ListByKind(KindFact, 100)
	if err != nil || len(facts) != 2 { // 起点 + 一条结论事实
		t.Errorf("重复收束多写了事实：facts=%d err=%v", len(facts), err)
	}
}

// TestConcludeWorksWithoutOrigin 老探索图可能没有起点事实：结论事实照写，只是不连边。
func TestConcludeWorksWithoutOrigin(t *testing.T) {
	_, es := concludeStore(t)
	mustGoal(t, es, "目标")
	mustDone(t, es, "跑完的意图")
	res, err := es.Conclude(map[string]any{"summary": "无中高危可行方向"})
	if err != nil {
		t.Fatal(err)
	}
	edges, err := es.EdgesTouching([]int64{res.FactID})
	if err != nil {
		t.Fatal(err)
	}
	if len(edges) != 0 {
		t.Errorf("没有起点事实时不该有边：%v", edges)
	}
}

// TestConcludeRefusesWithoutTouchingTheGraph 两条拒绝路径都是事务内回滚：被拒不留半截状态。
func TestConcludeRefusesWithoutTouchingTheGraph(t *testing.T) {
	t.Run("没有 open 目标：拒绝，未开始的意图不动", func(t *testing.T) {
		_, es := concludeStore(t)
		goal := mustGoal(t, es, "已 met 的目标")
		if err := es.SetNodeState(goal, "met"); err != nil {
			t.Fatal(err)
		}
		intent := mustIntent(t, es, "未开始")
		if _, err := es.Conclude(map[string]any{"summary": "x"}); !errors.Is(err, ErrConcludeNoOpenGoal) {
			t.Fatalf("err=%v, want ErrConcludeNoOpenGoal", err)
		}
		if got := nodeState(t, es, intent); got != "open" {
			t.Errorf("被拒时意图被动了：state=%q", got)
		}
	})
	t.Run("没有目标可收束时即使有 running 意图，报的也是没有 open 目标", func(t *testing.T) {
		_, es := concludeStore(t)
		intent := mustIntent(t, es, "在跑")
		if ok, err := es.ClaimIntent(intent, "worker"); err != nil || !ok {
			t.Fatalf("claim: ok=%v err=%v", ok, err)
		}
		if _, err := es.Conclude(map[string]any{"summary": "x"}); !errors.Is(err, ErrConcludeNoOpenGoal) {
			t.Fatalf("err=%v, want ErrConcludeNoOpenGoal", err)
		}
	})
	t.Run("还没跑过任何意图：拒绝（不能一上来就宣布没有可行方向），什么都不动", func(t *testing.T) {
		_, es := concludeStore(t)
		goal := mustGoal(t, es, "未达成的目标")
		open := mustIntent(t, es, "未开始")
		halted := mustIntent(t, es, "被停掉的")
		if _, err := es.Conclude(map[string]any{"summary": "x"}); !errors.Is(err, ErrConcludeNothingTried) {
			t.Fatalf("err=%v, want ErrConcludeNothingTried", err)
		}
		if got := nodeState(t, es, open); got != "open" {
			t.Errorf("被拒时未开始的意图被动了：state=%q", got)
		}
		if got := nodeState(t, es, goal); got != "open" {
			t.Errorf("被拒时目标被动了：state=%q", got)
		}
		// 被 kill_work 停掉的意图也算「跑过」。
		if err := es.SetIntentState(halted, "stopped"); err != nil {
			t.Fatal(err)
		}
		if _, err := es.Conclude(map[string]any{"summary": "x"}); err != nil {
			t.Fatalf("跑过一条之后收束应成功：%v", err)
		}
	})
	t.Run("有意图在跑：拒绝，open 意图与 open 目标都不动、不写事实", func(t *testing.T) {
		_, es := concludeStore(t)
		goal := mustGoal(t, es, "未达成的目标")
		mustDone(t, es, "跑完的")
		open := mustIntent(t, es, "未开始")
		running := mustIntent(t, es, "在跑")
		if ok, err := es.ClaimIntent(running, "worker"); err != nil || !ok {
			t.Fatalf("claim: ok=%v err=%v", ok, err)
		}
		if _, err := es.Conclude(map[string]any{"summary": "x"}); !errors.Is(err, ErrConcludeIntentRunning) {
			t.Fatalf("err=%v, want ErrConcludeIntentRunning", err)
		}
		if got := nodeState(t, es, open); got != "open" {
			t.Errorf("被拒时未开始的意图被动了：state=%q", got)
		}
		if got := nodeState(t, es, running); got != "running" {
			t.Errorf("被拒时在跑的意图被动了：state=%q", got)
		}
		if got := nodeState(t, es, goal); got != "open" {
			t.Errorf("被拒时目标被动了：state=%q", got)
		}
		if facts, err := es.ListByKind(KindFact, 100); err != nil || len(facts) != 0 {
			t.Errorf("被拒时写了事实：facts=%d err=%v", len(facts), err)
		}
		// 在跑的意图了结之后可以收束。
		if err := es.SetIntentState(running, "done"); err != nil {
			t.Fatal(err)
		}
		if _, err := es.Conclude(map[string]any{"summary": "x"}); err != nil {
			t.Fatalf("在跑意图结束后收束应成功：%v", err)
		}
	})
}

// TestConcludeAndClaimHaveExactlyOneWinner 收束与 worker 领取同一条意图并发时只能有一方成立：
// 领取先赢 → 意图 running、目标仍 open、收束全部被拒；收束先赢 → 意图 stopped、目标 abandoned、
// 领取全部落空。两边同时赢说明「先查后改」之间有缝。
func TestConcludeAndClaimHaveExactlyOneWinner(t *testing.T) {
	_, es := concludeStore(t)
	mustGoal(t, es, "未达成的目标")
	mustDone(t, es, "先跑完的一条")
	intent := mustIntent(t, es, "同一条意图")

	const contenders = 12
	var claimsWon, concludesWon atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range contenders {
		claim := i%2 == 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if claim {
				claimed, err := es.ClaimIntent(intent, "worker")
				if err != nil {
					t.Errorf("claim: %v", err)
					return
				}
				if claimed {
					claimsWon.Add(1)
				}
				return
			}
			if _, err := es.Conclude(map[string]any{"summary": "x"}); err == nil {
				concludesWon.Add(1)
			} else if !errors.Is(err, ErrConcludeIntentRunning) && !errors.Is(err, ErrConcludeNoOpenGoal) {
				t.Errorf("conclude: unexpected error %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()

	c, k := concludesWon.Load(), claimsWon.Load()
	if c+k != 1 {
		t.Fatalf("concludes won %d, claims won %d: exactly one side may win", c, k)
	}
	facts, err := es.ListByKind(KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	intentState, goalState := nodeState(t, es, intent), nodeState(t, es, mustGoalID(t, es))
	switch {
	case k == 1:
		if intentState != "running" || goalState != "open" || len(facts) != 0 {
			t.Fatalf("claim won but graph says otherwise: intent=%s goal=%s facts=%d", intentState, goalState, len(facts))
		}
	default:
		if intentState != "stopped" || goalState != "abandoned" || len(facts) != 1 {
			t.Fatalf("conclude won but graph says otherwise: intent=%s goal=%s facts=%d", intentState, goalState, len(facts))
		}
	}
}

// mustGoalID 返回本探索里唯一的目标节点 id（上面那条并发用例只建了一个目标）。
func mustGoalID(t *testing.T, es *ExplorationStore) int64 {
	t.Helper()
	goals, err := es.ListByKind(KindGoal, 10)
	if err != nil || len(goals) != 1 {
		t.Fatalf("goals=%d err=%v, want exactly one", len(goals), err)
	}
	return goals[0].ID
}
