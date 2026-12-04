package db

import (
	"context"
	"reflect"
	"testing"
)

// 批量回填挑候选：没有报告的、报告比证据旧的；误报 / 已忽略 / 重复的和没有探索节点的不要；
// 严重的在前、新的在前；能按任务收窄。

func backlogFinding(t *testing.T, d *DB, taskID, explorationID int64, summary, severity string) int64 {
	t.Helper()
	recorded, err := d.Exploration(explorationID).RecordFinding(context.Background(), RecordFindingInput{TaskID: taskID, ExplorationID: explorationID, Summary: summary, Severity: severity})
	if err != nil {
		t.Fatal(err)
	}
	// 登记漏洞会顺带写一条待分派的通知事件；任务删了它也不走（没有外键）。隔离库是共用的，
	// notification_test.go 里的用例按「一次分派处理完自己刚加的几条」断言，所以自己清掉。
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, recorded.FindingID) })
	return recorded.FindingID
}

func backlogIDs(list []*DBFinding) []int64 {
	out := []int64{}
	for _, f := range list {
		out = append(out, f.ID)
	}
	return out
}

func TestListReportBacklog(t *testing.T) {
	d := openReproDB(t)
	ctx := context.Background()
	task := replayTestTask(t, d)
	add := func(summary, severity string) int64 {
		return backlogFinding(t, d, task.ID, task.ExplorationID, summary, severity)
	}
	missingHigh := add("missing high", "high")
	missingLow := add("missing low", "low")
	missingCritical := add("missing critical", "critical")
	stale := add("stale", "high")
	fresh := add("fresh", "high")
	blank := add("blank report", "medium")
	noNode := add("no node", "high")
	falsePositive := add("false positive", "high")
	for _, id := range []int64{stale, fresh, blank} {
		if _, err := d.Exec(`UPDATE findings SET report='报告', report_evidence_version=evidence_version WHERE id=$1`, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Exec(`UPDATE findings SET report='   ' WHERE id=$1`, blank); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, stale); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET node_id=NULL WHERE id=$1`, noNode); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE findings SET status=$2 WHERE id=$1`, falsePositive, FindingFalsePositive); err != nil {
		t.Fatal(err)
	}
	other := replayTestTask(t, d)
	otherMissing := backlogFinding(t, d, other.ID, other.ExplorationID, "other task", "high")

	// missing：没有报告的，严重的在前、新的在前；只有空白的报告也算没有。
	got, err := d.ListReportBacklog(ctx, &task.ID, "missing", 0)
	if err != nil {
		t.Fatal(err)
	}
	if want := []int64{missingCritical, missingHigh, blank, missingLow}; !reflect.DeepEqual(backlogIDs(got), want) {
		t.Fatalf("missing：got %v want %v", backlogIDs(got), want)
	}
	// stale：只有报告比证据旧的那一条。
	if got, err = d.ListReportBacklog(ctx, &task.ID, "stale", 0); err != nil || !reflect.DeepEqual(backlogIDs(got), []int64{stale}) {
		t.Fatalf("stale：got %v err=%v", backlogIDs(got), err)
	}
	// all：两类都要，仍是严重的在前、新的在前。
	if got, err = d.ListReportBacklog(ctx, &task.ID, "all", 0); err != nil {
		t.Fatal(err)
	}
	if want := []int64{missingCritical, stale, missingHigh, blank, missingLow}; !reflect.DeepEqual(backlogIDs(got), want) {
		t.Fatalf("all：got %v want %v", backlogIDs(got), want)
	}
	// 按任务收窄：只看得到那个任务的。
	if got, err = d.ListReportBacklog(ctx, &other.ID, "all", 0); err != nil || !reflect.DeepEqual(backlogIDs(got), []int64{otherMissing}) {
		t.Fatalf("按任务：got %v err=%v", backlogIDs(got), err)
	}
	// limit 是上限；排在前面的先进。
	if got, err = d.ListReportBacklog(ctx, &task.ID, "missing", 2); err != nil || !reflect.DeepEqual(backlogIDs(got), []int64{missingCritical, missingHigh}) {
		t.Fatalf("limit：got %v err=%v", backlogIDs(got), err)
	}
	if _, err = d.ListReportBacklog(ctx, nil, "everything", 0); err == nil {
		t.Fatal("未知的模式应报错")
	}
	// 不限任务时，别的任务那条也在结果里（隔离库里还有别的用例留下的漏洞，只查它在不在）。
	if got, err = d.ListReportBacklog(ctx, nil, "missing", 100000); err != nil || !containsID(backlogIDs(got), otherMissing) {
		t.Fatalf("不限任务：err=%v", err)
	}
}

func containsID(ids []int64, want int64) bool {
	for _, id := range ids {
		if id == want {
			return true
		}
	}
	return false
}
