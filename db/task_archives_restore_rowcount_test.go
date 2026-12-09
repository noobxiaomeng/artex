package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestRestoreTaskRowCountErrorKeepsReason 盯的是「行数不对时把 nil 包进 %w」这一格：
// err==nil 但行数≠1 时必须给出真实原因（got N），而不是 %!w(<nil>)。
func TestRestoreTaskRowCountErrorKeepsReason(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("restore row count", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	// 直接把归档行推进到 restoring：本用例只走 restoreTaskArchive 的任务行校验，
	// 不关心前面的快照/写包流程。
	if _, err := d.Exec(`UPDATE task_archives SET state=$2 WHERE id=$1`, archive.ID, Restoring); err != nil {
		t.Fatal(err)
	}

	// tasks 表给一个合法但空的行集：decodeArchiveRows 不报错，行数 0。
	snapshot := &TaskArchiveSnapshot{
		FormatVersion:  TaskArchiveFormatVersion,
		TaskID:         task.ID,
		ExplorationID:  task.ExplorationID,
		Tables:         map[string]json.RawMessage{"tasks": json.RawMessage("[]")},
		DataCounts:     map[string]int64{},
		AggregateStats: map[string]any{},
	}
	_, err = d.RestoreTaskArchive(archive.ID, snapshot, 0)
	if err == nil {
		t.Fatal("restore with an empty tasks table must fail")
	}
	if strings.Contains(err.Error(), "%!w") {
		t.Fatalf("error wraps a nil cause: %v", err)
	}
	if !strings.Contains(err.Error(), "got 0") {
		t.Fatalf("error does not report the actual row count: %v", err)
	}
}
