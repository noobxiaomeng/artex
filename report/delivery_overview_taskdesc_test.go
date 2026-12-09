package report

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// TestDeliveryDocSnapshotCarriesTaskDescription 钉住「概览的任务描述」整条链路：
// BuildDeliveryDoc → 快照 JSON（入库的就是它）→ 解回 DeliveryDoc → Word 概览。
// 修复前 TaskDescription 与 Goal 共用 `json:"-"`，两字段都进不了快照：入库后概览的任务描述
// 永远是空的，Word 的「任务描述」整条链路是死的。
func TestDeliveryDocSnapshotCarriesTaskDescription(t *testing.T) {
	ready := DeriveDeliveryFinding(DeliveryInput{
		Finding: &db.DBFinding{ID: 1, Name: "越权访问", VulnClass: "IDOR", Severity: "high", Status: db.FindingConfirmed, Report: deliverySampleReport},
		Target:  "a.test",
	})
	doc, err := BuildDeliveryDoc(DeliveryDocInput{
		Title:           "某平台渗透测试报告",
		TaskDescription: "对某平台做渗透测试",
		IncludeOverview: true, // Word 的「任务描述」只在概览页渲染
		GeneratedAt:     time.Date(2026, 12, 6, 9, 0, 0, 0, time.UTC),
		Findings:        []DeliveryFinding{ready},
	})
	if err != nil {
		t.Fatal(err)
	}

	snapshot, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(snapshot), `"task_description":"对某平台做渗透测试"`) {
		t.Fatalf("快照里没有任务描述（json tag 没拆开？）：%s", snapshot)
	}

	// 入库的快照解回来还得带着任务描述——Word 是从快照渲染的。
	var restored DeliveryDoc
	if err := json.Unmarshal(snapshot, &restored); err != nil {
		t.Fatal(err)
	}
	if restored.TaskDescription != "对某平台做渗透测试" {
		t.Fatalf("快照解回后 TaskDescription = %q", restored.TaskDescription)
	}

	raw, err := DeliveryDocx(restored)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var body string
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		data, _ := io.ReadAll(rc)
		rc.Close()
		body = string(data)
	}
	if !strings.Contains(body, "对某平台做渗透测试") {
		t.Fatalf("Word 概览里没有任务描述：%s", body)
	}
}
