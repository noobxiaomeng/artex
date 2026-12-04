package db

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func deliveryFixtureFinding(t *testing.T, d *DB) int64 {
	t.Helper()
	task := replayTestTask(t, d)
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(context.Background(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "delivery fixture", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	return recorded.FindingID
}

func TestFindingDeliveryOverrideRoundTrip(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	findingID := deliveryFixtureFinding(t, d)

	if got, err := d.GetFindingDeliveryOverride(ctx, findingID); err != nil || got != nil {
		t.Fatalf("还没覆盖时应为空：err=%v got=%+v", err, got)
	}
	in := FindingDeliveryOverride{Title: " 人工标题 ", Hazard: "人工危害 https://a.test/x?token=abc", Description: "人工描述", Remediation: "人工修复"}
	if err := d.SetFindingDeliveryOverride(ctx, findingID, in); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetFindingDeliveryOverride(ctx, findingID)
	if err != nil || got == nil {
		t.Fatalf("应读回覆盖：%v %v", got, err)
	}
	if got.Title != "人工标题" || got.Hazard != "人工危害 https://a.test/x?token=%5BREDACTED%5D" || got.Description != "人工描述" || got.Reproduction != "" || got.Remediation != "人工修复" || got.UpdatedAt.IsZero() {
		t.Fatalf("覆盖内容：%+v", got)
	}
	// 复现段里的请求原文也脱敏。
	in.Reproduction = "```http\nPOST /x HTTP/1.1\nCookie: sid=secret\n\nuser=a\n```\n"
	if err := d.SetFindingDeliveryOverride(ctx, findingID, in); err != nil {
		t.Fatal(err)
	}
	if got, _ = d.GetFindingDeliveryOverride(ctx, findingID); !strings.Contains(got.Reproduction, "Cookie: [REDACTED]") || strings.Contains(got.Reproduction, "sid=secret") {
		t.Fatalf("复现覆盖里的凭据头应脱敏：%q", got.Reproduction)
	}
	// 批量读。
	batch, err := d.ListFindingDeliveryOverrides(ctx, []int64{findingID, 1 << 40})
	if err != nil || len(batch) != 1 || batch[findingID].Title != "人工标题" {
		t.Fatalf("批量读：%v %v", batch, err)
	}
	// 全部清空 = 删除覆盖。
	if err := d.SetFindingDeliveryOverride(ctx, findingID, FindingDeliveryOverride{}); err != nil {
		t.Fatal(err)
	}
	if got, err := d.GetFindingDeliveryOverride(ctx, findingID); err != nil || got != nil {
		t.Fatalf("清空后应为空：err=%v got=%+v", err, got)
	}
	// 不存在的漏洞；过长的内容。
	if err := d.SetFindingDeliveryOverride(ctx, 1<<40, in); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("漏洞不存在应报 ErrFindingNotFound，got %v", err)
	}
	in.Hazard = strings.Repeat("x", deliveryOverrideMax+1)
	if err := d.SetFindingDeliveryOverride(ctx, findingID, in); err == nil {
		t.Fatal("过长的覆盖应报错")
	}
}

func TestReportRecordsRoundTrip(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	taskA := replayTestTask(t, d)
	taskB := replayTestTask(t, d)
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM report_records WHERE title LIKE 'fixture report %'`)
	})
	snapshot := json.RawMessage(`{"title":"fixture report A","findings":[{"finding_id":"7","title":"x"}]}`)
	a, err := d.CreateReportRecord(ctx, ReportRecord{TaskID: &taskA.ID, Title: "fixture report A", Client: "某客户", CreatedBy: "ARTEX",
		FindingIDs: []int64{7, 9}, IncludeDetailed: true, IncludeOverview: true, Incomplete: 1, Stats: map[string]int{"high": 1, "critical": 1}, Snapshot: snapshot})
	if err != nil {
		t.Fatal(err)
	}
	if a.ID <= 0 || a.CreatedAt.IsZero() {
		t.Fatalf("保存后应带回编号与时间：%+v", a)
	}
	got, err := d.GetReportRecord(ctx, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !got.CreatedAt.Equal(a.CreatedAt) || got.TaskID == nil || *got.TaskID != taskA.ID || !sameJSON(got.Snapshot, snapshot) || !got.IncludeDetailed || !got.IncludeOverview || got.Incomplete != 1 {
		t.Fatalf("读回的记录：%+v", got)
	}
	if !reflect.DeepEqual(got.FindingIDs, []int64{7, 9}) || !reflect.DeepEqual(got.Stats, map[string]int{"high": 1, "critical": 1}) || got.Client != "某客户" || got.CreatedBy != "ARTEX" {
		t.Fatalf("读回的清单 / 统计：%+v", got)
	}
	// 不挂任务的汇总报告。
	b, err := d.CreateReportRecord(ctx, ReportRecord{Title: "fixture report B", Snapshot: json.RawMessage(`{"title":"fixture report B"}`)})
	if err != nil {
		t.Fatal(err)
	}
	if b.TaskID != nil || b.FindingIDs == nil || b.Stats == nil {
		t.Fatalf("默认值：%+v", b)
	}

	// 列表：新的在前、不带快照；可按任务过滤；带总数。
	list, total, err := d.ListReportRecords(ctx, nil, 10, 0)
	if err != nil || total < 2 || len(list) < 2 {
		t.Fatalf("列表：err=%v total=%d len=%d", err, total, len(list))
	}
	if list[0].ID != b.ID || list[0].Snapshot != nil || list[0].Title != "fixture report B" {
		t.Fatalf("列表项：%+v", list[0])
	}
	only, total, err := d.ListReportRecords(ctx, &taskA.ID, 10, 0)
	if err != nil || total != 1 || len(only) != 1 || only[0].ID != a.ID {
		t.Fatalf("按任务过滤：err=%v total=%d %+v", err, total, only)
	}
	only, total, err = d.ListReportRecords(ctx, &taskB.ID, 10, 0)
	if err != nil || total != 0 || len(only) != 0 {
		t.Fatalf("没有报告的任务：err=%v total=%d %+v", err, total, only)
	}

	// 删除。
	if err := d.DeleteReportRecord(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.GetReportRecord(ctx, a.ID); !errors.Is(err, ErrReportNotFound) {
		t.Fatalf("删除后应报 ErrReportNotFound，got %v", err)
	}
	if err := d.DeleteReportRecord(ctx, a.ID); !errors.Is(err, ErrReportNotFound) {
		t.Fatalf("重复删除应报 ErrReportNotFound，got %v", err)
	}

	// 校验：标题必填、快照必须是合法 JSON、漏洞编号必须为正、大小有上限。
	for name, bad := range map[string]ReportRecord{
		"没有标题":   {Snapshot: json.RawMessage(`{}`)},
		"没有快照":   {Title: "fixture report bad"},
		"快照不合法":  {Title: "fixture report bad", Snapshot: json.RawMessage(`{`)},
		"漏洞编号非法": {Title: "fixture report bad", Snapshot: json.RawMessage(`{}`), FindingIDs: []int64{3, 0}},
		"标题过长":   {Title: strings.Repeat("x", reportTitleMax+1), Snapshot: json.RawMessage(`{}`)},
		"快照过大":   {Title: "fixture report bad", Snapshot: json.RawMessage(`{"x":"` + strings.Repeat("x", reportSnapshotMax+1) + `"}`)},
	} {
		if _, err := d.CreateReportRecord(ctx, bad); err == nil {
			t.Fatalf("%s 应报错", name)
		}
	}
}

func TestDeleteFindingRemovesDeliveryOverride(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)
	recorded, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "override cascade", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingDeliveryOverride(ctx, recorded.FindingID, FindingDeliveryOverride{Title: "t"}); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM finding_delivery_overrides WHERE finding_id=$1`, recorded.FindingID).Scan(&n); err != nil || n != 1 {
		t.Fatalf("应有一行：err=%v n=%d", err, n)
	}
	if _, err := d.DeleteTaskCascade(task.ID, true, true); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM finding_delivery_overrides WHERE finding_id=$1`, recorded.FindingID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("删除漏洞应连带删除覆盖：err=%v n=%d", err, n)
	}
}

// sameJSON 比两段 JSON 的内容是否相同：快照存的是 JSONB，读回来键序与空白都会被数据库重排。
func sameJSON(a, b json.RawMessage) bool {
	var va, vb any
	if json.Unmarshal(a, &va) != nil || json.Unmarshal(b, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}
