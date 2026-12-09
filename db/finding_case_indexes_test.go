package db

import (
	"os"
	"strings"
	"testing"
)

// TestFindingCaseIndexesInstalled 钉住 finding_case_* 三张表上的补建索引：Open 会
// 逐次 Exec schema.sql（幂等），这里既核对 schema.sql 里确实写着这几条，也按索引名
// 查 pg_indexes 确认已经装上（后者证明 Open 真的执行到了）。
//
// 为什么两边都查：隔离库是跨轮次复用的，只查 pg_indexes 的话，schema.sql 里那条
// CREATE INDEX 被删掉也照样「过」（上一轮留下的索引还在），用例就钉不住回归。
//
// finding_case_suggestions 的 UNIQUE(left_id,right_id) 是有意删的，这张表的 PK 又是 id（不是
// left_id 前导），所以左右两列都要靠普通索引撑外键级联与重锚触发器；blocks 的 left_id 已有
// PK(left_id,right_id) 的前导索引，不重复建。
func TestFindingCaseIndexesInstalled(t *testing.T) {
	d := openReproDB(t)
	schema, err := os.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, want string }{
		{"idx_finding_case_events_case", "CREATE INDEX IF NOT EXISTS idx_finding_case_events_case ON finding_case_events(case_id)"},
		{"idx_finding_case_suggestions_left", "CREATE INDEX IF NOT EXISTS idx_finding_case_suggestions_left ON finding_case_suggestions(left_id)"},
		{"idx_finding_case_suggestions_right", "CREATE INDEX IF NOT EXISTS idx_finding_case_suggestions_right ON finding_case_suggestions(right_id)"},
		{"idx_finding_case_suggestions_task_state", "CREATE INDEX IF NOT EXISTS idx_finding_case_suggestions_task_state ON finding_case_suggestions(task_id, state)"},
		{"idx_finding_case_blocks_right", "CREATE INDEX IF NOT EXISTS idx_finding_case_blocks_right ON finding_case_blocks(right_id)"},
	} {
		if !strings.Contains(string(schema), tc.want) {
			t.Fatalf("schema.sql 缺这条索引：%s", tc.want)
		}
		var indexdef string
		err := d.QueryRow(`SELECT indexdef FROM pg_indexes WHERE schemaname = current_schema() AND indexname = $1`, tc.name).Scan(&indexdef)
		if err != nil {
			t.Fatalf("Open 之后应有索引 %s：%v", tc.name, err)
		}
		if !strings.HasSuffix(indexdef, tc.want[strings.Index(tc.want, "("):]) {
			t.Fatalf("索引 %s 的列不对：%s", tc.name, indexdef)
		}
	}
	// UNIQUE 那条是有意删的：确认它没有因为 CREATE TABLE IF NOT EXISTS 的写法被加回来。
	var dup bool
	if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM pg_indexes WHERE schemaname = current_schema() AND indexname = 'finding_case_suggestions_left_id_right_id_key')`).Scan(&dup); err != nil {
		t.Fatal(err)
	}
	if dup {
		t.Fatal("finding_case_suggestions 的 UNIQUE(left_id,right_id) 是有意删的，不该存在")
	}
}
