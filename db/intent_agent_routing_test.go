package db

import "testing"

// 意图路由（专职 agent slot）：payload.agent 标记的意图只能被对应
// agentFilter 的 Frontier/ClaimIntent 看到/认领；空 filter 只看无标记意图。
// 存量意图（无 agent 键）行为与改造前完全一致。

func seedRoutedIntents(t *testing.T, store *ExplorationStore) (plainID, fofaID int64) {
	t.Helper()
	var err error
	plainID, err = store.AddIntent(map[string]any{"summary": "普通意图"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	fofaID, err = store.AddIntent(map[string]any{"summary": "FOFA 资产收集", "agent": "fofa_scout"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	return plainID, fofaID
}

func TestFrontierForAgentFiltersByPayloadAgent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("intent routing frontier", "agent-routed intents")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	plainID, fofaID := seedRoutedIntents(t, store)

	ids := func(nodes []*Node) []int64 {
		out := []int64{}
		for _, n := range nodes {
			out = append(out, n.ID)
		}
		return out
	}
	assertOnly := func(got []int64, want int64, view string) {
		t.Helper()
		if len(got) != 1 || got[0] != want {
			t.Fatalf("%s view got %v, want [%d]", view, got, want)
		}
	}

	plain, err := store.FrontierForAgent(20, "")
	if err != nil {
		t.Fatal(err)
	}
	assertOnly(ids(plain), plainID, "普通 worker")

	fofa, err := store.FrontierForAgent(20, "fofa_scout")
	if err != nil {
		t.Fatal(err)
	}
	assertOnly(ids(fofa), fofaID, "fofa_scout")

	// 原 Frontier 保持全量视图（UI/结算用）。
	all, err := store.Frontier(20)
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 2 {
		t.Fatalf("unfiltered Frontier got %d nodes, want 2", len(all))
	}
}

func TestClaimIntentForAgentBlocksCrossClaim(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	expID, err := d.CreateExploration("intent routing claim", "agent-routed claims")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	store := d.Exploration(expID)
	plainID, fofaID := seedRoutedIntents(t, store)

	// 普通 worker 不能领 fofa 意图。
	if ok, err := store.ClaimIntentForAgent(fofaID, "work#1", ""); err != nil || ok {
		t.Fatalf("plain claim of routed intent: ok=%v err=%v, want ok=false", ok, err)
	}
	// fofa slot 不能领普通意图。
	if ok, err := store.ClaimIntentForAgent(plainID, "fofa#1", "fofa_scout"); err != nil || ok {
		t.Fatalf("fofa claim of plain intent: ok=%v err=%v, want ok=false", ok, err)
	}
	// 各自领各自的成功。
	if ok, err := store.ClaimIntentForAgent(fofaID, "fofa#1", "fofa_scout"); err != nil || !ok {
		t.Fatalf("fofa claim of routed intent: ok=%v err=%v, want ok=true", ok, err)
	}
	if ok, err := store.ClaimIntentForAgent(plainID, "work#1", ""); err != nil || !ok {
		t.Fatalf("plain claim of plain intent: ok=%v err=%v, want ok=true", ok, err)
	}
}
