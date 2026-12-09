package db

import (
	"os"
	"strings"
	"testing"
	"time"
)

// 任务归属落库：带任务起跑的会话把任务集合写进 conversations.bound_task_ids，
// 追问轮在进程重启之后才读得回来（见 server/conversation_sandbox.go）。
func TestAddConversationBoundTasks(t *testing.T) {
	d := openReproDB(t)
	conv, err := d.CreateConversation("chat", "bound tasks", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM conversations WHERE id=$1`, conv.ID) })

	if got := conv.BoundTaskIDs; len(got) != 0 {
		t.Fatalf("a new conversation is bound to %v, want nothing", got)
	}
	if err := d.AddConversationBoundTasks(conv.ID, []int64{30, 10}); err != nil {
		t.Fatal(err)
	}
	// A later run of the same conversation must not hide the tasks an earlier one
	// handled: the column accumulates, sorted and without duplicates.
	if err := d.AddConversationBoundTasks(conv.ID, []int64{10, 20}); err != nil {
		t.Fatal(err)
	}
	row, err := d.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", conv.ID, err)
	}
	want := []int64{10, 20, 30}
	if len(row.BoundTaskIDs) != len(want) {
		t.Fatalf("bound tasks = %v, want %v", row.BoundTaskIDs, want)
	}
	for i := range want {
		if row.BoundTaskIDs[i] != want[i] {
			t.Fatalf("bound tasks = %v, want %v", row.BoundTaskIDs, want)
		}
	}

	// Recording the same tasks again changes nothing and must not bump updated_at:
	// the trigger would otherwise float the conversation to the top of the list.
	var before time.Time
	if err := d.QueryRow(`SELECT updated_at FROM conversations WHERE id=$1`, conv.ID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := d.AddConversationBoundTasks(conv.ID, []int64{10, 30}); err != nil {
		t.Fatal(err)
	}
	var after time.Time
	if err := d.QueryRow(`SELECT updated_at FROM conversations WHERE id=$1`, conv.ID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(before) {
		t.Fatalf("a no-op update bumped updated_at: %v -> %v", before, after)
	}

	// Nothing to record, or a conversation that no longer exists: no error.
	if err := d.AddConversationBoundTasks(conv.ID, nil); err != nil {
		t.Fatalf("empty task list: %v", err)
	}
	if err := d.AddConversationBoundTasks(conv.ID, []int64{0, -1}); err != nil {
		t.Fatalf("non-positive task ids: %v", err)
	}
	if err := d.AddConversationBoundTasks(conv.ID+1_000_000, []int64{10}); err != nil {
		t.Fatalf("unknown conversation: %v", err)
	}
	row, err = d.GetConversation(conv.ID)
	if err != nil || row == nil {
		t.Fatalf("conversation %d: %v", conv.ID, err)
	}
	if len(row.BoundTaskIDs) != len(want) {
		t.Fatalf("bound tasks = %v, want %v", row.BoundTaskIDs, want)
	}
}

// 追问轮的回退查询按 report_conversation_id 反查 findings；没有索引就是每轮全表扫。
// 两边都查：只查 pg_indexes 的话，schema.sql 里那条 CREATE INDEX 被删掉也照样「过」
// （隔离库是跨轮次复用的，上一轮留下的索引还在）。
func TestFindingsReportConversationIndexInstalled(t *testing.T) {
	d := openReproDB(t)
	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	const want = "CREATE INDEX IF NOT EXISTS idx_findings_report_conversation ON findings(report_conversation_id) WHERE report_conversation_id IS NOT NULL"
	if !strings.Contains(string(schema), want) {
		t.Fatalf("schema.sql 缺这条索引：%s", want)
	}
	var indexdef string
	if err := d.QueryRow(`SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`,
		"idx_findings_report_conversation").Scan(&indexdef); err != nil {
		t.Fatalf("Open 之后应有索引 idx_findings_report_conversation：%v", err)
	}
	if !strings.HasSuffix(indexdef, "(report_conversation_id) WHERE (report_conversation_id IS NOT NULL)") {
		t.Fatalf("索引 idx_findings_report_conversation 的列不对：%s", indexdef)
	}
}
