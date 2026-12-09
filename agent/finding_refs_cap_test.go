package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// report_finding 的 traffic_refs 条数上限在 NormalizeTrafficRefs 收口：超限整条打回，
// 不落节点、不写 finding。
func TestReportFindingRejectsTooManyTrafficRefs(t *testing.T) {
	old := FindingTrafficBindingEnabled
	FindingTrafficBindingEnabled = func() bool { return true }
	t.Cleanup(func() { FindingTrafficBindingEnabled = old })
	tools, _ := gatedToolSet(t, false)
	refs := make([]string, 0, db.MaxTrafficRefsPerFinding+1)
	for i := range db.MaxTrafficRefsPerFinding + 1 {
		refs = append(refs, fmt.Sprintf(`{"traffic_id":"t-%03d","role":"proof"}`, i))
	}
	body := `{"vulnclass":"IDOR","severity":"high","summary":"订单接口未授权可读",` +
		`"evidence":"GET https://shop.example.test/api/orders HTTP/1.1 返回 200",` +
		`"traffic_refs":[` + strings.Join(refs, ",") + `]}`
	res, err := tools.addFinding().Call(t.Context(), json.RawMessage(body), nil)
	if err != nil {
		t.Fatalf("工具把错误当 error 返回了：%v", err)
	}
	text := res.Flatten()
	if !res.IsError || !strings.Contains(text, fmt.Sprintf("最多 %d 条", db.MaxTrafficRefsPerFinding)) {
		t.Fatalf("超上限应被打回并说明上限，实际 isError=%v %q", res.IsError, text)
	}
	if nodes, err := tools.ts.ListByKind(db.KindFinding, 10); err != nil || len(nodes) != 0 {
		t.Fatalf("被打回后不该留下漏洞节点：nodes=%d err=%v", len(nodes), err)
	}
}

// trafficRefsSchemaMaxItems 断言 schema 里真有 maxItems 这个键（SDK 的校验器不实现它，
// 它只是给模型看的提示；但没有用例盯它，删掉或拼错不会有测试发现）。
func TestReportFindingTrafficRefsSchemaCaps(t *testing.T) {
	tools, _ := gatedToolSet(t, false)
	props := tools.addFinding().InputSchema()["properties"].(map[string]any)
	refs := props["traffic_refs"].(map[string]any)
	if got, ok := refs["maxItems"].(int); !ok || got != db.MaxTrafficRefsPerFinding {
		t.Fatalf("report_finding.traffic_refs.maxItems=%v（%T），期望 %d", refs["maxItems"], refs["maxItems"], db.MaxTrafficRefsPerFinding)
	}
	hint := HintTrafficSchema()
	if got, ok := hint["maxItems"].(int); !ok || got != db.MaxTrafficRefsPerFinding {
		t.Fatalf("HintTrafficSchema.maxItems=%v（%T），期望 %d", hint["maxItems"], hint["maxItems"], db.MaxTrafficRefsPerFinding)
	}
}

// hugeEvidenceRecorder 交出一段比预算还大的「流量原文」，并记下交了几段。
type hugeEvidenceRecorder struct {
	chunks int
	size   int
}

func (r *hugeEvidenceRecorder) Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error) {
	return nil, errors.New("不该走到入库")
}

func (r *hugeEvidenceRecorder) EvidenceText(_ context.Context, _ []db.TrafficRef, consume func(string) error) error {
	for range 4 {
		r.chunks++
		if err := consume(strings.Repeat("x", r.size)); err != nil {
			return err
		}
	}
	return nil
}

// 绑定流量的原文超过总字节预算就停止累积并标 trafficErr（回验只拿台账核对，block 档不打回）。
func TestBoundTrafficTextStopsAtByteBudget(t *testing.T) {
	old := boundTrafficTextCap
	boundTrafficTextCap = 100
	t.Cleanup(func() { boundTrafficTextCap = old })
	rec := &hugeEvidenceRecorder{size: 60}
	ts := &ToolSet{findingRecorder: rec}
	texts, err := ts.boundTrafficText(t.Context(), []db.TrafficRef{{TrafficID: "t-1"}})
	if err == nil || !strings.Contains(err.Error(), "预算") {
		t.Fatalf("超预算应返回错误，实际 err=%v", err)
	}
	if len(texts) != 1 {
		t.Fatalf("超预算后不该继续累积：收到 %d 段（读了 %d 段）", len(texts), rec.chunks)
	}
}
