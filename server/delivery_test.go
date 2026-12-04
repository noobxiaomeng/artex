package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// 交付报告：五段内容与就绪度接口、报告的生成 / 列表 / 下载 / 删除（真库，隔离库由 artex-wf.py 指定）。
//
// 约定：内容来源的优先级是人工覆盖 > 结构化复现 > 详细报告章节 > 证据原文；Agent 写的原文在进交付内容前脱敏；
// 不就绪的默认进不了报告并逐条说明；不可交付的（误报 / 已忽略 / 重复 / SRC 拒收）怎么都进不了。

const deliveryFixtureReport = "## 概述\n概述一段。\n\n## 影响与危害\n危害一段。\n\n## 复现步骤\n\n### 步骤 1\n\n```\nGET /x HTTP/1.1\nCookie: sid=secret\n```\n\n## 修复建议\n1. 升级"

type deliveryFixture struct {
	*replayFixture
	taskID          int64
	readyID, bareID int64
}

func newDeliveryFixture(t *testing.T) *deliveryFixture {
	t.Helper()
	f := &deliveryFixture{replayFixture: newReplayFixture(t)}
	f.taskID = f.task("")
	var expID int64
	if err := f.d.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, f.taskID).Scan(&expID); err != nil {
		t.Fatal(err)
	}
	add := func(summary, severity string) int64 {
		t.Helper()
		recorded, err := f.d.Exploration(expID).RecordFinding(t.Context(), db.RecordFindingInput{TaskID: f.taskID, ExplorationID: expID, Summary: summary, Severity: severity})
		if err != nil {
			t.Fatal(err)
		}
		return recorded.FindingID
	}
	f.readyID, f.bareID = add("with report", "high"), add("without report", "low")
	if _, err := f.d.Exec(`UPDATE findings SET report=$1 WHERE id=$2`, deliveryFixtureReport, f.readyID); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = f.d.Exec(`DELETE FROM report_records WHERE task_id=$1`, f.taskID) })
	return f
}

func (f *deliveryFixture) jsonBody(rec *bytes.Buffer) map[string]any {
	f.t.Helper()
	var out map[string]any
	if err := json.Unmarshal(rec.Bytes(), &out); err != nil {
		f.t.Fatalf("响应不是 JSON：%v %s", err, rec.String())
	}
	return out
}

func TestFindingDeliveryEndpoints(t *testing.T) {
	f := newDeliveryFixture(t)
	readyPath := "/api/exploration/findings/" + strconv.FormatInt(f.readyID, 10) + "/delivery"
	barePath := "/api/exploration/findings/" + strconv.FormatInt(f.bareID, 10) + "/delivery"

	// 有详细报告的漏洞：就绪；Agent 写的原文里带着 Cookie，进交付内容前脱敏。
	delivery, override := f.getDelivery(readyPath)
	if !delivery.Ready || !delivery.Eligible || delivery.Hazard.Source != "report" || delivery.Title == "" {
		t.Fatalf("就绪度：%+v", delivery)
	}
	if strings.Contains(delivery.Reproduction.Text, "sid=secret") || !strings.Contains(delivery.Reproduction.Text, "Cookie: [REDACTED]") {
		t.Fatalf("复现章里的凭据头应脱敏：%q", delivery.Reproduction.Text)
	}
	if override != nil {
		t.Fatalf("还没有人工覆盖：%v", override)
	}

	// 没有详细报告、没有复现、没有证据：不就绪，四段都缺。
	if delivery, _ = f.getDelivery(barePath); delivery.Ready || len(delivery.Missing) != 4 {
		t.Fatalf("空漏洞应缺四项：%+v", delivery)
	}

	// 人工补全四段：就绪，来源 override，落库。
	rec := f.do("PUT", barePath, `{"hazard":"人工危害","description":"人工描述","reproduction":"人工复现","remediation":"1. 人工修复"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if delivery, override = f.getDelivery(barePath); !delivery.Ready || delivery.Hazard.Source != "override" || delivery.Remediation.Source != "override" || override == nil {
		t.Fatalf("人工覆盖后应就绪：%+v %v", delivery, override)
	}
	if saved, _ := f.d.GetFindingDeliveryOverride(t.Context(), f.bareID); saved == nil || saved.Hazard != "人工危害" {
		t.Fatalf("覆盖应落库：%+v", saved)
	}

	// 批量算就绪度：不存在的编号被跳过。
	rec = f.do("POST", "/api/exploration/findings/delivery-check", `{"ids":[`+strconv.FormatInt(f.readyID, 10)+`,`+strconv.FormatInt(f.bareID, 10)+`,999999999]}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	var batch struct {
		Items []report.DeliveryFinding `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &batch); err != nil || len(batch.Items) != 2 {
		t.Fatalf("批量：%v %s", err, rec.Body.String())
	}
	for _, item := range batch.Items {
		if !item.Ready {
			t.Fatalf("都应就绪：%+v", item)
		}
	}

	// 清掉覆盖：回到不就绪。
	if rec = f.do("DELETE", barePath, ""); rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if delivery, override = f.getDelivery(barePath); delivery.Ready || override != nil {
		t.Fatalf("清掉覆盖后应回到不就绪：%+v %v", delivery, override)
	}

	if rec = f.do("PUT", barePath, `{`); rec.Code != http.StatusBadRequest {
		t.Fatalf("坏 JSON 应 400，got %d", rec.Code)
	}
	if rec = f.do("GET", "/api/exploration/findings/1073741824/delivery", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("不存在的漏洞应 404，got %d", rec.Code)
	}
	if rec = f.do("POST", "/api/exploration/findings/delivery-check", `{"ids":[]}`); rec.Code != http.StatusBadRequest {
		t.Fatalf("空清单应 400，got %d", rec.Code)
	}
}

// getDelivery 读一个漏洞的交付内容：解出来的五段，以及原始响应里的 override 字段。
func (f *deliveryFixture) getDelivery(path string) (report.DeliveryFinding, any) {
	f.t.Helper()
	body := f.jsonBody(f.do("GET", path, "").Body)
	var delivery report.DeliveryFinding
	if err := json.Unmarshal(deliveryBytes(body), &delivery); err != nil {
		f.t.Fatal(err)
	}
	return delivery, body["override"]
}

func deliveryBytes(body map[string]any) []byte {
	raw, _ := json.Marshal(body["delivery"])
	return raw
}

func TestReportEndpoints(t *testing.T) {
	f := newDeliveryFixture(t)
	ids := `"` + strconv.FormatInt(f.readyID, 10) + `","` + strconv.FormatInt(f.bareID, 10) + `"`
	body := `{"task_id":` + strconv.FormatInt(f.taskID, 10) + `,"finding_ids":[` + ids + `]}`

	// 不就绪的默认拦下，并逐条说明。
	rec := f.do("POST", "/api/reports", body)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	var rejected struct {
		Problems []report.DeliveryProblem `json:"problems"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rejected); err != nil || len(rejected.Problems) != 1 || rejected.Problems[0].FindingID != f.bareID || !rejected.Problems[0].Eligible {
		t.Fatalf("应只有不就绪的那一条，且它是可交付的：%v %s", err, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "sid=secret") {
		t.Fatal("错误信息里不应带出凭据")
	}

	// 允许带不完整的：生成入库。
	complete := `{"task_id":` + strconv.FormatInt(f.taskID, 10) + `,"finding_ids":[` + ids + `],"allow_incomplete":true,"include_overview":true,"client":"某客户"}`
	rec = f.do("POST", "/api/reports", complete)
	if rec.Code != http.StatusCreated {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	created := f.jsonBody(rec.Body)
	record := created["record"].(map[string]any)
	id := record["id"].(string)
	if record["title"] != "任务 #"+strconv.FormatInt(f.taskID, 10)+" 漏洞报告" || record["finding_count"] != float64(2) || record["client"] != "某客户" || record["created_by"] != "ARTEX" || record["incomplete"] != float64(1) {
		t.Fatalf("记录：%v", record)
	}
	doc := created["doc"].(map[string]any)
	if findings := doc["findings"].([]any); len(findings) != 2 || findings[0].(map[string]any)["finding_id"] != float64(f.readyID) {
		t.Fatalf("文档应按等级排序：%v", doc["findings"])
	}

	// 列表（不带快照）与详情（带快照）。
	rec = f.do("GET", "/api/reports?task_id="+strconv.FormatInt(f.taskID, 10), "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":1`) || strings.Contains(rec.Body.String(), `"snapshot"`) {
		t.Fatalf("列表：%d %s", rec.Code, rec.Body.String())
	}
	if rec = f.do("GET", "/api/reports?task_id=1073741824", ""); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"total":0`) {
		t.Fatalf("别的任务看不到：%d %s", rec.Code, rec.Body.String())
	}
	rec = f.do("GET", "/api/reports/"+id, "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"doc"`) || strings.Contains(rec.Body.String(), "sid=secret") {
		t.Fatalf("详情：%d %.300s", rec.Code, rec.Body.String())
	}

	// 下载 Word：合法的 zip、内容类型与文件名都对。
	rec = f.do("GET", "/api/reports/"+id+"/docx", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "wordprocessingml") {
		t.Fatalf("Content-Type：%q", ct)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, ".docx") || !strings.Contains(cd, "attachment") {
		t.Fatalf("Content-Disposition：%q", cd)
	}
	if raw := rec.Body.Bytes(); len(raw) < 1000 || !bytes.HasPrefix(raw, []byte("PK")) {
		t.Fatalf("Word 文件：%d 字节 %q", len(raw), raw[:4])
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatal(err)
	}
	parts := map[string]bool{}
	for _, file := range zr.File {
		parts[file.Name] = true
	}
	if !parts["word/document.xml"] {
		t.Fatalf("zip 部件：%v", parts)
	}

	// 下载 Markdown。
	rec = f.do("GET", "/api/reports/"+id+"/markdown", "")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Header().Get("Content-Type"), "text/markdown") || !strings.Contains(rec.Body.String(), "漏洞标题：") || strings.Contains(rec.Body.String(), "sid=secret") {
		t.Fatalf("Markdown：%d %.300s", rec.Code, rec.Body.String())
	}

	// 删除。
	if rec = f.do("DELETE", "/api/reports/"+id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("删除应 204，got %d", rec.Code)
	}
	if rec = f.do("GET", "/api/reports/"+id, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("删除后应 404，got %d", rec.Code)
	}
	if rec = f.do("DELETE", "/api/reports/"+id, ""); rec.Code != http.StatusNotFound {
		t.Fatalf("重复删除应 404，got %d", rec.Code)
	}

	// 漏洞编号也接受数字写法。
	if rec = f.do("POST", "/api/exploration/findings/delivery-check", `{"ids":[`+strconv.FormatInt(f.readyID, 10)+`]}`); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"finding_id":`+strconv.FormatInt(f.readyID, 10)) {
		t.Fatalf("数字编号：%d %s", rec.Code, rec.Body.String())
	}
	// 参数问题。
	for name, bad := range map[string]struct {
		body string
		code int
	}{
		"没有漏洞":   {`{"title":"x"}`, http.StatusBadRequest},
		"漏洞不存在":  {`{"finding_ids":[1073741824]}`, http.StatusBadRequest},
		"任务不存在":  {`{"task_id":1073741824,"finding_ids":[` + ids + `]}`, http.StatusNotFound},
		"坏 JSON": {`{`, http.StatusBadRequest},
	} {
		if rec = f.do("POST", "/api/reports", bad.body); rec.Code != bad.code {
			t.Fatalf("%s：got %d want %d %s", name, rec.Code, bad.code, rec.Body.String())
		}
	}
	if rec = f.do("GET", "/api/reports/abc", ""); rec.Code != http.StatusNotFound {
		t.Fatalf("非法编号应 404，got %d", rec.Code)
	}
}

func TestReportRefusesIneligibleFindings(t *testing.T) {
	f := newDeliveryFixture(t)
	if _, err := f.d.Exec(`UPDATE findings SET status='ignored' WHERE id=$1`, f.bareID); err != nil {
		t.Fatal(err)
	}
	body := `{"finding_ids":["` + strconv.FormatInt(f.readyID, 10) + `","` + strconv.FormatInt(f.bareID, 10) + `"],"allow_incomplete":true}`
	rec := f.do("POST", "/api/reports", body)
	if rec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("已忽略的漏洞即使允许不完整也进不了报告，got %d %s", rec.Code, rec.Body.String())
	}
	var rejected struct {
		Problems []report.DeliveryProblem `json:"problems"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &rejected); err != nil || len(rejected.Problems) != 1 || rejected.Problems[0].Eligible || !strings.Contains(rejected.Problems[0].Reason, "已忽略") {
		t.Fatalf("问题清单：%v %s", err, rec.Body.String())
	}
	if rec = f.do("GET", "/api/reports", ""); rec.Code != http.StatusOK {
		t.Fatalf("全部报告的列表应 200，got %d", rec.Code)
	}
}
