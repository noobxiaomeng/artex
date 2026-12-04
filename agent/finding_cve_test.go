package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/evidence"
)

// report_finding 的可选 cve：给了就规范成大写存到漏洞上，回包里带着它在不在 CISA 在野利用目录里；
// 形态不对不挡漏洞，只在回包里说明没存；不给时回包里不出现这几个字段。
func TestReportFindingOptionalCVE(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("cve optional", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	// 离线漏洞库里放一条在野利用的、一条不在目录里的。
	_, err = d.Exec(`INSERT INTO vulnintel.cves (id, published_at, last_modified, summary, kev, kev_added)
VALUES ('CVE-2099-9401', now() - interval '2 days', now() - interval '1 day', 'kev', true, '2099-02-03'),
       ('CVE-2099-9402', now() - interval '2 days', now() - interval '1 day', 'plain', false, '')`)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM vulnintel.cves WHERE id LIKE 'CVE-2099-94%'`)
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
	base := `"vulnclass":"TEST","summary":"cve","severity":"high","evidence":"$ curl -s https://a.test/x"`

	// 在野利用的：编号规范成大写，带着 KEV 标记与收录日期。
	raw, out := call(`{` + base + `,"cve":" cve-2099-9401 "}`)
	if out["cve"] != "CVE-2099-9401" || out["kev"] != true || out["kev_added"] != "2099-02-03" {
		t.Fatalf("应回规范的编号与在野利用标记：%s", raw)
	}
	if _, has := out["cve_note"]; has {
		t.Fatalf("存下了就不该带说明字段：%s", raw)
	}
	saved, err := d.GetFinding(parseFindingID(out["finding_id"].(string)))
	if err != nil || saved == nil || saved.CVE != "CVE-2099-9401" {
		t.Fatalf("库里应存下编号：err=%v got=%+v", err, saved)
	}

	// 不在目录里的：有编号，kev 是 false。
	raw, out = call(`{` + base + `,"cve":"CVE-2099-9402"}`)
	if out["cve"] != "CVE-2099-9402" || out["kev"] != false {
		t.Fatalf("不在目录里的应回编号与 kev=false：%s", raw)
	}

	// 形态不对：漏洞照常登记，编号不存，说明里讲清楚。
	raw, out = call(`{` + base + `,"cve":"log4shell"}`)
	if _, has := out["cve"]; has {
		t.Fatalf("形态不对时不该带 cve：%s", raw)
	}
	note, _ := out["cve_note"].(string)
	if !strings.Contains(note, "编号") {
		t.Fatalf("形态不对时应说明没存及原因：%s", raw)
	}
	if got, err := d.GetFinding(parseFindingID(out["finding_id"].(string))); err != nil || got == nil || got.CVE != "" {
		t.Fatalf("形态不对不应影响漏洞登记、也不该存编号：err=%v got=%+v", err, got)
	}

	// 不给、给空串：都不出现这几个字段。
	for _, extra := range []string{``, `,"cve":""`, `,"cve":"   "`} {
		raw, out = call(`{` + base + extra + `}`)
		for _, field := range []string{"cve", "kev", "kev_added", "cve_note"} {
			if _, has := out[field]; has {
				t.Fatalf("不带 cve 时回包不该出现 %q：%s", field, raw)
			}
		}
	}

	// 契约：cve 是可选的字符串参数（模型实际拿到的那一份）。
	schema := map[string]any{}
	rawSchema, _ := json.Marshal(ts.addFinding().InputSchema())
	if err := json.Unmarshal(rawSchema, &schema); err != nil {
		t.Fatal(err)
	}
	props, _ := schema["properties"].(map[string]any)
	cve, _ := props["cve"].(map[string]any)
	if cve == nil || cve["type"] != "string" {
		t.Fatalf("schema 应有 cve 字符串参数：%v", props["cve"])
	}
	for _, required := range schema["required"].([]any) {
		if required == "cve" {
			t.Fatal("cve 必须是可选的")
		}
	}
}
