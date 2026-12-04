package agent

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func workerLineageTestDB(t *testing.T) *db.DB {
	t.Helper()
	d := testDB(t)
	// Registered first, so later task cleanups run before closing the connection.
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// The source task is persistent memory already: an intent may use its facts and
// findings as parents, and the worker must see those parents without expanding
// the source's own source tasks.
func TestWorkerLineageIncludesDirectSourceParents(t *testing.T) {
	d := workerLineageTestDB(t)

	createTask := func(name string, sourceIDs []int64) *db.Task {
		t.Helper()
		task, err := d.CreateTaskWithOptions(name, name+" goal", db.TaskCreateOptions{
			SourceTaskIDs: sourceIDs,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
		return task
	}
	grand := createTask("lineage grand", nil)
	source := createTask("lineage source", []int64{grand.ID})
	current := createTask("lineage current", []int64{source.ID})

	addNode := func(store *db.ExplorationStore, kind, summary string) int64 {
		t.Helper()
		id, err := store.AddNode(kind, map[string]any{"summary": summary}, 0, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	grandStore := d.Exploration(grand.ExplorationID)
	sourceStore := d.Exploration(source.ExplorationID)
	currentStore := d.Exploration(current.ExplorationID)
	indirectFact := addNode(grandStore, db.KindFact, "indirect-lineage-marker")
	sourceAncestor := addNode(sourceStore, db.KindFact, "source-ancestor-marker")
	sourceFact := addNode(sourceStore, db.KindFact, "source-fact-marker")
	sourceFinding := addNode(sourceStore, db.KindFinding, "source-finding-marker")
	localAncestor := addNode(currentStore, db.KindFact, "local-ancestor-marker")
	localFact := addNode(currentStore, db.KindFact, "local-fact-marker")
	for _, edge := range []struct {
		store *db.ExplorationStore
		from  int64
		to    int64
	}{
		{store: sourceStore, from: indirectFact, to: sourceFact},
		{store: sourceStore, from: sourceAncestor, to: sourceFact},
		{store: currentStore, from: localAncestor, to: localFact},
	} {
		if err := edge.store.Link(edge.from, db.RelDerivedFrom, edge.to); err != nil {
			t.Fatal(err)
		}
	}
	parentIDs := make([]json.RawMessage, 0, 3)
	for _, id := range []int64{sourceFact, sourceFinding, localFact} {
		raw, _ := json.Marshal(id)
		parentIDs = append(parentIDs, raw)
	}
	tools := NewToolSet(currentStore, "worker")
	intentID, err := tools.addOneIntent(intentItem{
		Summary:   "continue a verified source observation",
		ParentIDs: parentIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Even a stale/corrupt cross-task edge must not expose an indirect source.
	if err := currentStore.Link(indirectFact, db.RelDerivedFrom, intentID); err != nil {
		t.Fatal(err)
	}
	intent, err := currentStore.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent lookup: node=%+v err=%v", intent, err)
	}
	overview := tools.workerLineageOverview(intent)
	for _, want := range []string{
		fmt.Sprintf("fact#%d [source_task_id=%d inherited=true] source-fact-marker", sourceFact, source.ID),
		fmt.Sprintf("finding#%d [source_task_id=%d inherited=true] source-finding-marker", sourceFinding, source.ID),
		fmt.Sprintf("fact#%d local-fact-marker", localFact),
		fmt.Sprintf("fact#%d local-ancestor-marker", localAncestor),
	} {
		if !strings.Contains(overview, want) {
			t.Errorf("lineage missing %q: %s", want, overview)
		}
	}
	for _, unwanted := range []string{"indirect-lineage-marker", "source-ancestor-marker"} {
		if strings.Contains(overview, unwanted) {
			t.Errorf("lineage expanded source ancestry %q: %s", unwanted, overview)
		}
	}
}

func TestWorkerLineageSkipsUnavailableSourceParent(t *testing.T) {
	d := workerLineageTestDB(t)

	source, err := d.CreateTask("lineage unavailable source", "source goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = d.Exec("UPDATE tasks SET deleted_at=NULL WHERE id=$1", source.ID)
		_ = d.DeleteTask(source.ID)
	})
	current, err := d.CreateTaskWithOptions("lineage current", "current goal", db.TaskCreateOptions{
		SourceTaskIDs: []int64{source.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(current.ID) })
	sourceStore := d.Exploration(source.ExplorationID)
	sourceFact, err := sourceStore.AddNode(db.KindFact, map[string]any{
		"summary": "unavailable-parent-marker",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	currentStore := d.Exploration(current.ExplorationID)
	localFact, err := currentStore.AddNode(db.KindFact, map[string]any{
		"summary": "surviving-local-marker",
	}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := NewToolSet(currentStore, "worker")
	parentIDs := make([]json.RawMessage, 0, 2)
	for _, id := range []int64{sourceFact, localFact} {
		raw, _ := json.Marshal(id)
		parentIDs = append(parentIDs, raw)
	}
	intentID, err := tools.addOneIntent(intentItem{
		Summary:   "keep local work when a source disappears",
		ParentIDs: parentIDs,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Preserve the edge and fact so this exercises a no-longer-visible parent,
	// rather than relying on foreign-key cascades to remove the lineage edge.
	if _, err := d.Exec("UPDATE tasks SET deleted_at=now() WHERE id=$1", source.ID); err != nil {
		t.Fatal(err)
	}
	intent, err := currentStore.GetNode(intentID)
	if err != nil || intent == nil {
		t.Fatalf("intent lookup: node=%+v err=%v", intent, err)
	}
	overview := tools.workerLineageOverview(intent)
	if strings.Contains(overview, "unavailable-parent-marker") {
		t.Fatalf("unavailable source leaked into lineage: %s", overview)
	}
	if !strings.Contains(overview, "surviving-local-marker") {
		t.Fatalf("local lineage disappeared with its source: %s", overview)
	}
}
