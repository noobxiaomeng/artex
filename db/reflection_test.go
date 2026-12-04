package db

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func payloadOf(t *testing.T, node *Node) map[string]any {
	t.Helper()
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatalf("payload 不是 JSON 对象：%s (%v)", node.Payload, err)
	}
	return payload
}

func reflectionOf(t *testing.T, node *Node) IntentReflection {
	t.Helper()
	raw, ok := payloadOf(t, node)["reflection"]
	if !ok {
		t.Fatalf("payload 里应有 reflection：%s", node.Payload)
	}
	encoded, _ := json.Marshal(raw)
	var r IntentReflection
	if err := json.Unmarshal(encoded, &r); err != nil {
		t.Fatalf("reflection 解析不了：%s (%v)", encoded, err)
	}
	return r
}

// Total 是四类写回的总和，情报也算。
func TestWriteBackCountsTotal(t *testing.T) {
	if got := (WriteBackCounts{Intelligence: 1, Facts: 2, Assets: 3, Findings: 4}).Total(); got != 10 {
		t.Fatalf("总数应把四类都算上：%d", got)
	}
	if got := (WriteBackCounts{}).Total(); got != 0 {
		t.Fatalf("空的是 0：%d", got)
	}
}

// SetIntentReflection 把终态反思写进意图节点自己的 payload：只在终态时写、state 用库里的
// 现值、其余键原样保留；重开后再写会覆盖同一个键。
func TestSetIntentReflection(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("intent reflection", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	exp := d.Exploration(task.ExplorationID)
	intent, err := exp.AddIntent(map[string]any{"summary": "测上传绕过", "priority": 5, "asset_ids": []any{int64(7)}}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	sample := IntentReflection{
		Dimension: "upload", State: "exhausted", Reason: "budget", Lesson: "用到上限仍无产出。",
		Wrote: WriteBackCounts{Facts: 2, Findings: 1}, ToolCalls: 9, ToolErrors: 3, Yield: 3, Anchors: []int64{7},
		RecordedAt: time.Date(2026, 12, 1, 21, 0, 0, 0, time.UTC),
	}

	t.Run("不在终态：不写", func(t *testing.T) {
		err := exp.SetIntentReflection(t.Context(), intent, sample)
		if !errors.Is(err, ErrIntentNotTerminal) {
			t.Fatalf("open 的意图不该写反思，应回 ErrIntentNotTerminal，实际 %v", err)
		}
		node, _ := exp.GetNode(intent)
		if _, ok := payloadOf(t, node)["reflection"]; ok {
			t.Fatalf("payload 不该被改动：%s", node.Payload)
		}
	})

	t.Run("终态：合并写入，state 用库里的现值", func(t *testing.T) {
		if err := exp.SetIntentState(intent, "done"); err != nil {
			t.Fatal(err)
		}
		if err := exp.SetIntentReflection(t.Context(), intent, sample); err != nil {
			t.Fatal(err)
		}
		node, _ := exp.GetNode(intent)
		payload := payloadOf(t, node)
		if payload["summary"] != "测上传绕过" || payload["priority"] != float64(5) {
			t.Fatalf("其余键应原样保留：%s", node.Payload)
		}
		got := reflectionOf(t, node)
		if got.State != "done" || got.Dimension != "upload" || got.Reason != "budget" || got.Lesson != sample.Lesson {
			t.Fatalf("反思内容不符（state 应是库里的 done）：%+v", got)
		}
		if got.Wrote.Facts != 2 || got.Wrote.Findings != 1 || got.ToolCalls != 9 || got.ToolErrors != 3 || got.Yield != 3 || len(got.Anchors) != 1 {
			t.Fatalf("计数应原样落库：%+v", got)
		}
		if got.RecordedAt.IsZero() {
			t.Fatal("应记下写入时间")
		}
	})

	t.Run("重开：不写，旧反思留在原地（读取方只认终态）", func(t *testing.T) {
		// 重跑只针对没善终的意图（blocked / exhausted / stopped），done 不重开。
		if err := exp.SetIntentState(intent, "exhausted"); err != nil {
			t.Fatal(err)
		}
		if reopened, err := exp.ReopenIntent(intent); err != nil || !reopened {
			t.Fatalf("exhausted 的意图应能重开：reopened=%v err=%v", reopened, err)
		}
		if err := exp.SetIntentReflection(t.Context(), intent, sample); !errors.Is(err, ErrIntentNotTerminal) {
			t.Fatalf("重开的意图不该写反思，实际 %v", err)
		}
		node, _ := exp.GetNode(intent)
		if got := reflectionOf(t, node); got.State != "done" {
			t.Fatalf("旧反思应原样留着：%+v", got)
		}
	})

	t.Run("再次到终态：覆盖同一个键", func(t *testing.T) {
		if err := exp.SetIntentState(intent, "exhausted"); err != nil {
			t.Fatal(err)
		}
		again := sample
		again.Lesson = "第二次的教训。"
		if err := exp.SetIntentReflection(t.Context(), intent, again); err != nil {
			t.Fatal(err)
		}
		node, _ := exp.GetNode(intent)
		if got := reflectionOf(t, node); got.Lesson != "第二次的教训。" || got.State != "exhausted" {
			t.Fatalf("应以最新一份为准：%+v", got)
		}
	})

	t.Run("不是意图的节点：报错", func(t *testing.T) {
		fact, err := exp.AddNode(KindFact, map[string]any{"summary": "fact"}, 0, "confirmed", "worker-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := exp.SetIntentReflection(t.Context(), fact, sample); err == nil || !strings.Contains(err.Error(), "not an intent") {
			t.Fatalf("事实节点不该写反思，应明说不是意图，实际 %v", err)
		}
	})

	t.Run("别的探索里的意图：写不进去", func(t *testing.T) {
		other, err := d.CreateTask("intent reflection other", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(other.ID) })
		foreign, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "别人的意图"}, 5, nil, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Exploration(other.ExplorationID).SetIntentState(foreign, "done"); err != nil {
			t.Fatal(err)
		}
		if err := exp.SetIntentReflection(t.Context(), foreign, sample); err == nil {
			t.Fatal("用别的探索的 store 不该写得进去")
		}
		node, _ := d.Exploration(other.ExplorationID).GetNode(foreign)
		if _, ok := payloadOf(t, node)["reflection"]; ok {
			t.Fatalf("那条意图不该被改动：%s", node.Payload)
		}
	})

	t.Run("没给锚定资产时从库里补", func(t *testing.T) {
		assets := d.Assets()
		var ids []int64
		for i := 0; i < 2; i++ {
			id, err := assets.UpsertRootDomain(UpsertRootDomainReq{Domain: fmt.Sprintf("reflection-%d-%d.test", task.ID, i), TaskID: task.ID})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		t.Cleanup(func() { _, _ = assets.DeleteByIDs(ids) })
		anchored, err := exp.AddIntent(map[string]any{"summary": "带锚的意图"}, 5, ids, "planner")
		if err != nil {
			t.Fatal(err)
		}
		if err := exp.SetIntentState(anchored, "done"); err != nil {
			t.Fatal(err)
		}
		if err := exp.SetIntentReflection(t.Context(), anchored, IntentReflection{Dimension: "recon", Lesson: "完成。"}); err != nil {
			t.Fatal(err)
		}
		node, _ := exp.GetNode(anchored)
		if got := reflectionOf(t, node); len(got.Anchors) != 2 || got.Anchors[0] != ids[0] || got.Anchors[1] != ids[1] {
			t.Fatalf("反思应带上意图锚定的资产（按 id 升序）：%+v", got)
		}
	})
}

// ReflectionOf：只认终态意图节点上带着教训的反思；其余一律 ok=false。
func TestReflectionOf(t *testing.T) {
	lesson := func(state string) json.RawMessage {
		raw, _ := json.Marshal(map[string]any{"reflection": IntentReflection{Dimension: "upload", State: state, Lesson: "教训"}})
		return raw
	}
	for _, state := range []string{"done", "blocked", "exhausted", "stopped"} {
		if r, ok := ReflectionOf(&Node{ID: 1, Kind: KindIntent, State: state, Payload: lesson(state)}); !ok || r.Lesson != "教训" || r.Dimension != "upload" || r.State != state {
			t.Fatalf("终态 %s 的意图应带着反思：%+v %v", state, r, ok)
		}
	}
	for name, n := range map[string]*Node{
		"nil":  nil,
		"不是意图": {ID: 2, Kind: KindFact, State: "confirmed", Payload: lesson("confirmed")},
		"不是意图、哪怕状态名恰好是终态": {ID: 9, Kind: KindFact, State: "done", Payload: lesson("done")},
		"不在终态":            {ID: 3, Kind: KindIntent, State: "open", Payload: lesson("open")},
		"没有反思":            {ID: 4, Kind: KindIntent, State: "done", Payload: json.RawMessage(`{"summary":"x"}`)},
		"反思不是对象":          {ID: 5, Kind: KindIntent, State: "done", Payload: json.RawMessage(`{"reflection":"x"}`)},
		"没有教训":            {ID: 6, Kind: KindIntent, State: "done", Payload: json.RawMessage(`{"reflection":{"dimension":"upload"}}`)},
		"反思里有字段类型不对":      {ID: 7, Kind: KindIntent, State: "done", Payload: json.RawMessage(`{"reflection":{"lesson":"教训","tool_calls":"x"}}`)},
		"payload 不是 JSON": {ID: 8, Kind: KindIntent, State: "done", Payload: json.RawMessage(`[1]`)},
	} {
		if _, ok := ReflectionOf(n); ok {
			t.Errorf("%s：不该认成反思", name)
		}
	}
}
