package db

import "testing"

// TestRecentLogsClampsNonPositiveLimit db 层也兜底 limit<=0：负数原样进 LIMIT 会让 PG 报
// "LIMIT must not be negative"（接口 500），0 会让调用方按 len(rows)==limit 算出的 has_more
// 恒真。server 层已夹过一遍，这里防将来别的调用方直接传负数。
func TestRecentLogsClampsNonPositiveLimit(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()
	defer d.Exec(`DELETE FROM server_logs WHERE tag='logs-clamp-test'`)

	for i := 0; i < 3; i++ {
		if _, err := d.InsertLog("info", "logs-clamp-test", "line"); err != nil {
			t.Fatal(err)
		}
	}
	for _, limit := range []int{-5, 0} {
		rows, err := d.RecentLogs(limit)
		if err != nil {
			t.Fatalf("RecentLogs(%d): %v", limit, err)
		}
		if len(rows) == 0 {
			t.Fatalf("RecentLogs(%d) 兜底后应返回日志行，实际空列表", limit)
		}
	}
	// ListLogsBefore 同一条兜底。
	var before int64
	if err := d.QueryRow(`SELECT max(id) FROM server_logs WHERE tag='logs-clamp-test'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if rows, err := d.ListLogsBefore(before+1, -1); err != nil {
		t.Fatalf("ListLogsBefore(-1): %v", err)
	} else if len(rows) == 0 {
		t.Fatal("ListLogsBefore(-1) 兜底后应返回日志行，实际空列表")
	}
}
