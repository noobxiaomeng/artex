package traffic

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func recordTaskFlow(t *testing.T, tr *Traffic, flowKey, taskID, host, path string, body []byte) string {
	t.Helper()
	f := newFlow(host, "GET", path, nil, body)
	f.Id = uuid.MustParse(flowKey)
	if taskID != "" {
		tr.flowAttr.Store(f.Id, SourceIdentity{Scope: "task", OwnerID: taskID})
	}
	tr.record(f)
	var id string
	if err := tr.DB().QueryRow(`SELECT id FROM exchanges WHERE url=?`, f.Request.URL.String()).Scan(&id); err != nil {
		t.Fatalf("exchange id: %v", err)
	}
	return id
}

func callTrafficTool(t *testing.T, tr *Traffic, name string, ctx context.Context, input map[string]any) string {
	t.Helper()
	for _, tool := range tr.Tools() {
		if tool.Name() != name {
			continue
		}
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		result, err := tool.Call(ctx, raw, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return result.Flatten()
	}
	t.Fatalf("tool %s not found", name)
	return ""
}

func TestTrafficToolsEnforceTaskScope(t *testing.T) {
	tr, _ := openTraffic(t)
	task10ID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000010", "10", "shared.example", "/task10", []byte("task ten proof"))
	task20ID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000020", "20", "shared.example", "/task20", []byte("task twenty secret"))
	legacyID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000001", "", "shared.example", "/legacy", []byte("legacy proof"))
	ctx := WithTaskScope(context.Background(), TaskScope{TaskIDs: []string{"10"}, Hosts: []string{"shared.example"}})

	search := callTrafficTool(t, tr, "traffic_search", ctx, map[string]any{"host": "shared.example", "limit": 10})
	if !strings.Contains(search, "/task10") || !strings.Contains(search, "/legacy") || strings.Contains(search, "/task20") {
		t.Fatalf("task-scoped search = %s", search)
	}
	if got := callTrafficTool(t, tr, "traffic_get", ctx, map[string]any{"id": task10ID}); !strings.Contains(got, "task ten proof") {
		t.Fatalf("own traffic_get = %s", got)
	}
	if got := callTrafficTool(t, tr, "traffic_get", ctx, map[string]any{"id": legacyID}); !strings.Contains(got, "legacy proof") {
		t.Fatalf("legacy traffic_get = %s", got)
	}
	if got := callTrafficTool(t, tr, "traffic_get", ctx, map[string]any{"id": task20ID}); strings.Contains(got, "task twenty secret") {
		t.Fatalf("foreign traffic_get leaked: %s", got)
	}

	emptyScope := WithTaskScope(context.Background(), TaskScope{TaskIDs: []string{"10"}})
	search = callTrafficTool(t, tr, "traffic_search", emptyScope, map[string]any{"host": "shared.example", "limit": 10})
	if !strings.Contains(search, "/task10") || strings.Contains(search, "/legacy") || strings.Contains(search, "/task20") {
		t.Fatalf("empty-host-scope search = %s", search)
	}
	if got := callTrafficTool(t, tr, "traffic_get", emptyScope, map[string]any{"id": legacyID}); strings.Contains(got, "legacy proof") {
		t.Fatalf("empty-host-scope legacy read leaked: %s", got)
	}
}

func TestTrafficSearchNonHTTPUsesContextTaskScope(t *testing.T) {
	tr, _ := openTraffic(t)
	for _, taskID := range []string{"10", "20"} {
		if err := tr.RecordNetFlow(NetFlowRecord{ID: "net-" + taskID, TS: 1, Protocol: "tcp", DstHost: "shared.example", SandboxScope: "task", SandboxOwnerID: taskID}); err != nil {
			t.Fatal(err)
		}
		if err := tr.RecordDNSQuery(DNSQueryRecord{ID: "dns-" + taskID, TS: 1, QName: "shared.example", SandboxScope: "task", SandboxOwnerID: taskID}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := WithTaskScope(context.Background(), TaskScope{TaskIDs: []string{"10"}, Hosts: []string{"shared.example"}})
	for _, protocol := range []string{"tcp", "dns"} {
		t.Run(protocol, func(t *testing.T) {
			got := callTrafficTool(t, tr, "traffic_search", ctx, map[string]any{"protocol": protocol, "task_id": "20", "limit": 10})
			if !strings.Contains(got, "-10") || strings.Contains(got, "-20") {
				t.Fatalf("model task_id bypassed context scope: %s", got)
			}
		})
	}
}

func TestTrafficBlobEnforcesTaskScopeAndAllowsSharedContent(t *testing.T) {
	tr, _ := openTraffic(t)
	sharedBody := bytes.Repeat([]byte("shared-content-"), maxInlineBody/8)
	recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000011", "10", "shared.example", "/shared10", sharedBody)
	recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000021", "20", "shared.example", "/shared20", sharedBody)
	foreignBody := bytes.Repeat([]byte("foreign-content-"), maxInlineBody/8)
	recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000022", "20", "foreign.example", "/foreign20", foreignBody)

	var sharedHash, foreignHash string
	if err := tr.DB().QueryRow(`SELECT hash FROM blob_refs WHERE exchange_id=(SELECT id FROM exchanges WHERE url LIKE '%/shared10') LIMIT 1`).Scan(&sharedHash); err != nil {
		t.Fatal(err)
	}
	if err := tr.DB().QueryRow(`SELECT hash FROM blob_refs WHERE exchange_id=(SELECT id FROM exchanges WHERE url LIKE '%/foreign20') LIMIT 1`).Scan(&foreignHash); err != nil {
		t.Fatal(err)
	}
	ctx := WithTaskScope(context.Background(), TaskScope{TaskIDs: []string{"10"}, Hosts: []string{"shared.example"}})
	if got := callTrafficTool(t, tr, "traffic_blob", ctx, map[string]any{"hash": sharedHash, "length": 64}); !strings.Contains(got, "shared-content-") {
		t.Fatalf("shared blob = %s", got)
	}
	if got := callTrafficTool(t, tr, "traffic_blob", ctx, map[string]any{"hash": foreignHash, "length": 64}); strings.Contains(got, "foreign-content-") {
		t.Fatalf("foreign blob leaked: %s", got)
	}
}

// A merged trigger run is bound to several tasks at once: every one of them is
// in scope, and nothing outside the list is.
func TestTrafficToolsScopeCoversEveryBoundTask(t *testing.T) {
	tr, _ := openTraffic(t)
	task10ID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000010", "10", "shared.example", "/task10", []byte("task ten proof"))
	task20ID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000020", "20", "other.example", "/task20", []byte("task twenty proof"))
	task30ID := recordTaskFlow(t, tr, "00000000-0000-0000-0000-000000000030", "30", "shared.example", "/task30", []byte("task thirty secret"))
	for _, taskID := range []string{"10", "20", "30"} {
		if err := tr.RecordNetFlow(NetFlowRecord{ID: "net-" + taskID, TS: 1, Protocol: "tcp", DstHost: "shared.example", SandboxScope: "task", SandboxOwnerID: taskID}); err != nil {
			t.Fatal(err)
		}
		if err := tr.RecordDNSQuery(DNSQueryRecord{ID: "dns-" + taskID, TS: 1, QName: "shared.example", SandboxScope: "task", SandboxOwnerID: taskID}); err != nil {
			t.Fatal(err)
		}
	}
	ctx := WithTaskScope(context.Background(), TaskScope{TaskIDs: []string{"10", "20"}, Hosts: []string{"shared.example", "other.example"}})

	if got := callTrafficTool(t, tr, "traffic_search", ctx, map[string]any{"host": "shared.example", "limit": 10}); !strings.Contains(got, "/task10") || strings.Contains(got, "/task30") {
		t.Fatalf("merged search on a host shared with an unbound task = %s", got)
	}
	if got := callTrafficTool(t, tr, "traffic_search", ctx, map[string]any{"host": "other.example", "limit": 10}); !strings.Contains(got, "/task20") {
		t.Fatalf("merged search on the second bound task's host = %s", got)
	}
	for _, tc := range []struct{ id, proof string }{{task10ID, "task ten proof"}, {task20ID, "task twenty proof"}} {
		if got := callTrafficTool(t, tr, "traffic_get", ctx, map[string]any{"id": tc.id}); !strings.Contains(got, tc.proof) {
			t.Fatalf("bound task not readable (%s): %s", tc.proof, got)
		}
	}
	if got := callTrafficTool(t, tr, "traffic_get", ctx, map[string]any{"id": task30ID}); strings.Contains(got, "task thirty secret") {
		t.Fatalf("task outside the bound list leaked: %s", got)
	}
	for _, protocol := range []string{"tcp", "dns"} {
		t.Run(protocol, func(t *testing.T) {
			got := callTrafficTool(t, tr, "traffic_search", ctx, map[string]any{"protocol": protocol, "limit": 10})
			if !strings.Contains(got, "-10") || !strings.Contains(got, "-20") || strings.Contains(got, "-30") {
				t.Fatalf("merged %s search = %s", protocol, got)
			}
		})
	}
}
