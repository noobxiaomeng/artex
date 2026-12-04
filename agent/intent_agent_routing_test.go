package agent

import (
	"encoding/json"
	"strings"
	"testing"
)

// add_intent 的 agent 路由参数：白名单外拒绝；合法值写入 payload.agent，
// 供 db 层 FrontierForAgent/ClaimIntentForAgent 分流。

func TestAddIntentRejectsUnknownAgent(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("intent agent allowlist", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	tools := NewToolSet(d.Exploration(task.ExplorationID), "planner")

	_, err = tools.addOneIntent(intentItem{Summary: "bad route", Agent: "evil_agent"})
	if err == nil || !strings.Contains(err.Error(), "白名单") {
		t.Fatalf("err=%v, want allowlist rejection mentioning 白名单", err)
	}
}

func TestAddIntentRoutesToAgentPayload(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("intent agent payload", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")

	id, err := tools.addOneIntent(intentItem{Summary: "收集 x.com 资产", Agent: "fofa_scout"})
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("node=%v err=%v", node, err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["agent"] != "fofa_scout" {
		t.Fatalf("payload.agent=%v, want fofa_scout", payload["agent"])
	}
	routed, err := store.FrontierForAgent(20, "fofa_scout")
	if err != nil {
		t.Fatal(err)
	}
	if len(routed) != 1 || routed[0].ID != id {
		t.Fatalf("routed frontier got %d nodes, want exactly #%d", len(routed), id)
	}
}
