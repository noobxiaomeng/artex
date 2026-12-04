package server

import (
	"testing"

	"github.com/Autumn-27/artex/db"
)

// H4: the final report reflects only qualified dispositions — the same gate as
// the agent's own findings_total (agent/tools.go). Nodes whose findings row is
// a manual discard or an SRC rejection are dropped; nodes without a findings
// row are kept (absence is not a rejection).
func TestFilterEffectiveFindingNodes(t *testing.T) {
	nodes := []*db.Node{
		{ID: 1}, // eligible — kept
		{ID: 2}, // ignored — dropped
		{ID: 3}, // false_positive — dropped
		{ID: 4}, // intake rejected — dropped
		{ID: 5}, // no findings row — kept
		{ID: 6}, // needs_review intake (not rejected) — kept
	}
	meta := map[int64]db.FindingMeta{
		1: {Status: "confirmed"},
		2: {Status: "ignored"},
		3: {Status: "false_positive"},
		4: {Status: "pending", IntakeStatus: "rejected"},
		6: {Status: "pending", IntakeStatus: "needs_review"},
	}
	got := filterEffectiveFindingNodes(nodes, meta)
	wantIDs := []int64{1, 5, 6}
	if len(got) != len(wantIDs) {
		t.Fatalf("kept %d nodes, want %d", len(got), len(wantIDs))
	}
	for i, id := range wantIDs {
		if got[i].ID != id {
			t.Fatalf("node %d = %d, want %d", i, got[i].ID, id)
		}
	}
}
