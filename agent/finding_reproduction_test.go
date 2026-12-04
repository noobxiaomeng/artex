package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
)

// report_finding 的可选 reproduction：带了就随漏洞一起存；有问题只丢复现、不丢漏洞；不带时输出与从前一致。
func TestReportFindingOptionalReproduction(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("repro optional", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID, ts.worker = d.Exploration(task.ExplorationID), task.ID, "fixture"
	ts.SetFindingRecorder(evidence.New(d, nil, t.TempDir()))
	call := func(body string) (string, map[string]any) {
		t.Helper()
		res, err := ts.addFinding().Call(t.Context(), json.RawMessage(body), nil)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.SplitN(res.Flatten(), "\n", 2)
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "finding recorded: ") {
			t.Fatalf("漏洞应照常登记：%s", res.Flatten())
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(lines[1]), &out); err != nil {
			t.Fatal(err)
		}
		return lines[1], out
	}
	base := `"vulnclass":"TEST","summary":"repro","severity":"medium","evidence":"$ curl -s https://a.test/x"`

	// 合法：存下来，请求里的凭据已脱敏。
	raw, out := call(`{` + base + `,"reproduction":{"entry_point":"https://a.test/me?token=abc","prerequisites":["普通账号"],"steps":[{"request":"GET /me HTTP/1.1\nCookie: sid=secret\n\n","expected":"200","proves":"越权"}]}}`)
	if out["reproduction_status"] != db.ReproductionStatusSaved {
		t.Fatalf("应报告已保存：%s", raw)
	}
	if _, has := out["reproduction_note"]; has {
		t.Fatalf("保存成功时不应带说明字段：%s", raw)
	}
	id, _ := out["finding_id"].(string)
	saved, err := d.GetFindingReproduction(t.Context(), parseFindingID(id))
	if err != nil || saved == nil || len(saved.Steps) != 1 {
		t.Fatalf("应能读回复现：err=%v got=%+v", err, saved)
	}
	if want := "GET /me HTTP/1.1\nCookie: [REDACTED]\n\n"; saved.Steps[0].Request != want {
		t.Fatalf("请求原文应脱敏：got %q want %q", saved.Steps[0].Request, want)
	}
	if saved.Source != db.ReproductionSourceAgent {
		t.Fatalf("上报写入的来源应是 agent：%q", saved.Source)
	}

	// 不合法：漏洞照常登记，复现跳过并说明原因。
	raw, out = call(`{` + base + `,"reproduction":{"steps":[]}}`)
	if out["reproduction_status"] != db.ReproductionStatusSkipped || !strings.Contains(raw, "至少") {
		t.Fatalf("应报告跳过及原因：%s", raw)
	}
	id, _ = out["finding_id"].(string)
	if got, err := d.GetFinding(parseFindingID(id)); err != nil || got == nil {
		t.Fatalf("复现有问题不应影响漏洞登记：err=%v", err)
	}

	// 不带：没有这两个字段。顺手带的 null / 空对象同样当没给。
	for _, extra := range []string{``, `,"reproduction":null`, `,"reproduction":{}`} {
		raw, out = call(`{` + base + extra + `}`)
		if _, has := out["reproduction_status"]; has || strings.Contains(raw, "reproduction") {
			t.Fatalf("不带复现时输出不应出现复现字段：%s", raw)
		}
	}

	// 格式不对：漏洞照常登记，复现跳过，说明里是真实原因。
	raw, out = call(`{` + base + `,"reproduction":{"steps":"不是数组"}}`)
	if out["reproduction_status"] != db.ReproductionStatusSkipped || !strings.Contains(raw, "格式不对") {
		t.Fatalf("格式不对应报告跳过及原因：%s", raw)
	}
	id, _ = out["finding_id"].(string)
	if got, err := d.GetFinding(parseFindingID(id)); err != nil || got == nil {
		t.Fatalf("复现格式不对不应影响漏洞登记：err=%v", err)
	}

	// 契约：reproduction 是可选对象，steps 里每一步只要求 proves。看的是模型实际拿到的那一份（JSON 往返之后）。
	schema := map[string]any{}
	rawSchema, _ := json.Marshal(ts.addFinding().InputSchema())
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	repro, _ := props["reproduction"].(map[string]any)
	if repro == nil || repro["type"] != "object" {
		t.Fatalf("schema 应有 reproduction 对象：%v", props["reproduction"])
	}
	for _, required := range schema["required"].([]any) {
		if required == "reproduction" {
			t.Fatal("reproduction 必须是可选的")
		}
	}
	stepProps, _ := repro["properties"].(map[string]any)["steps"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)
	for _, name := range []string{"traffic_id", "replay_id", "request", "response", "expected", "proves"} {
		if _, ok := stepProps[name]; !ok {
			t.Fatalf("步骤 schema 缺 %q：%v", name, stepProps)
		}
	}
}

func parseFindingID(raw string) int64 {
	var id int64
	_ = json.Unmarshal([]byte(raw), &id)
	return id
}
