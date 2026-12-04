package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/poc"
)

// 发现的关联 CVE 与「在野利用」标记（路线 3.8 的 a 档）怎么到界面上：详情与分页列表的回包带 cve / kev / kev_added，
// 没给编号的不出现这几个键；report_finding 的 cve 参数播种进老库的工具定义里，不动用户改过的说明与其它参数。
func TestFindingCVEDTOAndAPI(t *testing.T) {
	s, _, do := trafficEvidenceServer(t)
	pg := s.m.pg
	seedFindingCVEs(t, pg, "CVE-2099-95", "2099-05-06")
	// 只连库建一个任务（不经过引擎），发现挂在它名下。
	task, err := pg.CreateTask("finding cve api", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteTask(task.ID) })
	record := func(cve string) int64 {
		t.Helper()
		out, err := s.evidenceStore().Record(context.Background(), db.RecordFindingInput{
			TaskID: task.ID, ExplorationID: task.ExplorationID, Worker: "test", VulnClass: "TEST", Name: "cve " + cve, Severity: "high",
			Summary: "cve " + cve, Evidence: "x", CVE: cve,
		}, nil)
		if err != nil {
			t.Fatalf("登记带 cve=%q 的漏洞: %v", cve, err)
		}
		return out.FindingID
	}
	kevID, plainID, noneID := record("CVE-2099-9501"), record("CVE-2099-9502"), record("")

	// 详情：在野利用的带三个键；不在目录里的 kev 明写 false；没给编号的不出现。
	marks := func(body []byte) map[string]json.RawMessage {
		t.Helper()
		out := map[string]json.RawMessage{}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("解回包：%v %s", err, body)
		}
		return out
	}
	resp := do(http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(kevID, 10), "")
	if resp.Code != http.StatusOK {
		t.Fatalf("详情：%d %s", resp.Code, resp.Body.String())
	}
	if m := marks(resp.Body.Bytes()); string(m["cve"]) != `"CVE-2099-9501"` || string(m["kev"]) != "true" || string(m["kev_added"]) != `"2099-05-06"` {
		t.Fatalf("详情应带 cve / kev / kev_added：%s", resp.Body.String())
	}
	resp = do(http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(plainID, 10), "")
	if m := marks(resp.Body.Bytes()); string(m["cve"]) != `"CVE-2099-9502"` || string(m["kev"]) != "false" || len(m["kev_added"]) != 0 {
		t.Fatalf("不在目录里的应回 cve 与 kev=false、不带 kev_added：%s", resp.Body.String())
	}
	resp = do(http.MethodGet, "/api/exploration/findings/"+strconv.FormatInt(noneID, 10), "")
	if m := marks(resp.Body.Bytes()); len(m["cve"]) != 0 || len(m["kev"]) != 0 || len(m["kev_added"]) != 0 {
		t.Fatalf("没给编号时详情不该出现这三个键：%s", resp.Body.String())
	}

	// 分页列表（全局「发现」页）同样带出来。
	resp = do(http.MethodGet, "/api/exploration/findings?page=1&limit=200", "")
	if resp.Code != http.StatusOK {
		t.Fatalf("列表：%d %s", resp.Code, resp.Body.String())
	}
	var page struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(resp.Body.Bytes(), &page); err != nil {
		t.Fatal(err)
	}
	byID := map[string]map[string]json.RawMessage{}
	for _, item := range page.Items {
		byID[string(item["finding_id"])] = item
	}
	if m := byID[`"`+strconv.FormatInt(kevID, 10)+`"`]; m == nil || string(m["kev"]) != "true" || string(m["kev_added"]) != `"2099-05-06"` {
		t.Fatalf("列表里在野利用的那条：%v", m)
	}
	if m := byID[`"`+strconv.FormatInt(noneID, 10)+`"`]; m == nil || len(m["cve"]) != 0 || len(m["kev"]) != 0 {
		t.Fatalf("列表里没给编号的那条不该带键：%v", m)
	}
}

// seedFindingCVETool 给老库的 report_finding 补 cve 参数：只加这一个属性，用户改过的说明、其它参数、绑定、启停都不动；
// 播过一次就不再碰（之后用户改 cve 的说明也不会被覆盖）。
func TestSeedFindingCVETool(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	old, err := pg.GetTool("report_finding")
	if err != nil || old == nil {
		t.Fatal("missing report_finding", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(old.Agents)
		pg.UpdateTool(old.Key, old.Description, old.Schema, bindings, old.Enabled)
	})
	custom := json.RawMessage(`{"type":"object","properties":{"evidence":{"type":"string","description":"user evidence instructions"}},"required":["evidence"]}`)
	if err := pg.UpdateTool("report_finding", "user description", custom, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	if _, err := pg.Exec(`DELETE FROM settings WHERE key='finding_cve_tools_v1'`); err != nil {
		t.Fatal(err)
	}
	// 用完把标记也清掉：恢复成「没播过」的样子，与恢复的旧工具定义对得上，别的用例照常从头播。
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM settings WHERE key='finding_cve_tools_v1'`) })

	s.seedFindingCVETool()
	tool, err := pg.GetTool("report_finding")
	if err != nil || tool == nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(tool.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	cve, has := schema.Properties["cve"]
	if !has || len(cve) == 0 {
		t.Fatalf("工具定义里应补上 cve 参数：%s", tool.Schema)
	}
	if tool.Enabled || tool.Description != "user description" || len(tool.Agents) != 1 || tool.Agents[0] != "worker" ||
		len(schema.Required) != 1 || schema.Required[0] != "evidence" || !strings.Contains(string(schema.Properties["evidence"]), "user evidence instructions") {
		t.Fatalf("用户改过的配置被覆盖了：%+v %s", tool, tool.Schema)
	}

	// 用户后来改了 cve 的说明：再播种（比如重启）不覆盖。
	edited := map[string]any{}
	if err := json.Unmarshal(tool.Schema, &edited); err != nil {
		t.Fatal(err)
	}
	edited["properties"].(map[string]any)["cve"] = map[string]any{"type": "string", "description": "my cve wording"}
	raw, _ := json.Marshal(edited)
	if err := pg.UpdateTool("report_finding", tool.Description, raw, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	s.seedFindingCVETool()
	tool, _ = pg.GetTool("report_finding")
	if !strings.Contains(string(tool.Schema), "my cve wording") {
		t.Fatalf("播过一次之后不该再覆盖用户的改动：%s", tool.Schema)
	}
	if v, _, _ := pg.GetSetting("finding_cve_tools_v1"); v != "true" {
		t.Fatalf("应记下播过的标记：%q", v)
	}
}

// PoC 库页面的列表与详情带 KEV 标记（a 档的「PoC」那一处；此前只有模型的 search_poc 工具带）：关联的 CVE 里有在野利用的
// 就标出来并给最早的收录日期；标记跟着离线漏洞库走。
func TestPocPageMarksKEV(t *testing.T) {
	f := newPocFixture(t)
	seedFindingCVEs(t, f.d, "CVE-2099-96", "2099-06-07")
	ids := map[string]int64{}
	for name, body := range map[string]string{
		"kev":    `{"name":"kev poc","content":"GET /k","cve":["CVE-2099-9601","CVE-2099-9602"]}`,
		"plain":  `{"name":"plain poc","content":"GET /p","cve":"CVE-2099-9602"}`,
		"no cve": `{"name":"no cve poc","content":"GET /n"}`,
	} {
		rec := f.do(http.MethodPost, "/api/pocs", body)
		if rec.Code != http.StatusCreated {
			t.Fatalf("新建 %s：%d %s", name, rec.Code, rec.Body.String())
		}
		ids[name] = f.entry(rec).ID
	}
	type marked struct {
		poc.Entry
		KEV      bool   `json:"kev"`
		KEVAdded string `json:"kev_added"`
	}
	byName := func() map[string]marked {
		t.Helper()
		rec := f.do(http.MethodGet, "/api/pocs?limit=50", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("列表：%d %s", rec.Code, rec.Body.String())
		}
		var out struct {
			Pocs []marked `json:"pocs"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		got := map[string]marked{}
		for _, p := range out.Pocs {
			got[p.Name] = p
		}
		return got
	}
	list := byName()
	if p := list["kev poc"]; !p.KEV || p.KEVAdded != "2099-06-07" || len(p.CVE) != 2 {
		t.Fatalf("关联了在野利用 CVE 的条目应标出来、给最早的收录日期：%+v", p)
	}
	if p := list["plain poc"]; p.KEV || p.KEVAdded != "" {
		t.Fatalf("关联的 CVE 不在目录里就不标：%+v", p)
	}
	if p := list["no cve poc"]; p.KEV || p.KEVAdded != "" {
		t.Fatalf("没关联 CVE 的条目不该标：%+v", p)
	}
	rec := f.do(http.MethodGet, "/api/pocs/"+strconv.FormatInt(ids["kev"], 10), "")
	var detail marked
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || !detail.KEV || detail.KEVAdded != "2099-06-07" {
		t.Fatalf("详情应带标记：%d %s", rec.Code, rec.Body.String())
	}

	// 标记跟着库走：那条 CVE 从目录里出来了（或被撤销），页面上跟着变。
	if _, err := f.d.Exec(`UPDATE vulnintel.cves SET kev = false, kev_added = '' WHERE id = 'CVE-2099-9601'`); err != nil {
		t.Fatal(err)
	}
	if p := byName()["kev poc"]; p.KEV {
		t.Fatalf("目录变了页面应跟着变：%+v", p)
	}
}

// seedFindingCVEs 在离线漏洞库里放两条：一条在野利用的（前缀 01，收录日期 added），一条不在目录里的（前缀 02）。
func seedFindingCVEs(t *testing.T, d *db.DB, prefix, added string) {
	t.Helper()
	_, err := d.Exec(`INSERT INTO vulnintel.cves (id, published_at, last_modified, summary, kev, kev_added)
VALUES ($1, now() - interval '2 days', now() - interval '1 day', 'kev one', true, $2),
       ($3, now() - interval '2 days', now() - interval '1 day', 'plain one', false, '')`, prefix+"01", added, prefix+"02")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM vulnintel.cves WHERE id LIKE $1`, prefix+"%") })
}
