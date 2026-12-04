package db

import (
	"fmt"
	"testing"
	"time"
)

// 任务 14：人工授权范围条目的唯一写入点 RecordManualScope 的三个用例。
// 全部自建自清（t.Cleanup 删任务，task_scope.task_id 级联），可在同一 artex_test 反复跑。

func TestRecordManualScopeInserts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("manual scope insert", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	domain := fmt.Sprintf("manual-insert-%d.example.test", time.Now().UnixNano())
	ts, err := as.ResolveScope(TaskScope{TaskID: task.ID, Kind: "subdomain"}, "subdomain", domain, "审批放行", "manual")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	added, err := as.RecordManualScope(task.ID, ts)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if !added {
		t.Fatal("RecordManualScope added=false, want true")
	}
	var source, reason string
	if err := d.QueryRow(`SELECT source, COALESCE(reason,'') FROM task_scope
WHERE task_id=$1 AND kind='subdomain' AND COALESCE(domain,'')=$2`, task.ID, domain).Scan(&source, &reason); err != nil {
		t.Fatalf("select: %v", err)
	}
	if source != "manual" || reason != "审批放行" {
		t.Fatalf("row source=%q reason=%q, want manual/审批放行", source, reason)
	}
}

func TestRecordManualScopePromotesPending(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("manual scope promote", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	domain := fmt.Sprintf("promote-%d.example.test", time.Now().UnixNano())
	var origID int64
	var origCreated time.Time
	if err := d.QueryRow(`INSERT INTO task_scope(task_id, kind, domain, source)
VALUES ($1,'subdomain',$2,'pending') RETURNING id, created_at`, task.ID, domain).Scan(&origID, &origCreated); err != nil {
		t.Fatalf("insert pending: %v", err)
	}

	as := d.Assets()
	ts, err := as.ResolveScope(TaskScope{TaskID: task.ID, Kind: "subdomain"}, "subdomain", domain, "审批放行", "manual")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	added, err := as.RecordManualScope(task.ID, ts)
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if !added {
		t.Fatal("RecordManualScope added=false, want true (promotion)")
	}

	var gotID int64
	var gotSource string
	var gotCreated time.Time
	if err := d.QueryRow(`SELECT id, source, created_at FROM task_scope
WHERE task_id=$1 AND kind='subdomain' AND COALESCE(domain,'')=$2`, task.ID, domain).Scan(&gotID, &gotSource, &gotCreated); err != nil {
		t.Fatalf("select: %v", err)
	}
	if gotID != origID {
		t.Fatalf("promotion changed id: got %d want %d", gotID, origID)
	}
	if !gotCreated.Equal(origCreated) {
		t.Fatalf("promotion changed created_at: got %v want %v", gotCreated, origCreated)
	}
	if gotSource != "manual" {
		t.Fatalf("source=%q, want manual", gotSource)
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='subdomain' AND COALESCE(domain,'')=$2`, task.ID, domain).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("row count=%d, want 1", count)
	}
}

func TestRecordManualScopeDuplicate(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("manual scope duplicate", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	domain := fmt.Sprintf("dup-%d.example.test", time.Now().UnixNano())
	first, err := as.ResolveScope(TaskScope{TaskID: task.ID, Kind: "subdomain"}, "subdomain", domain, "审批放行", "manual")
	if err != nil {
		t.Fatalf("resolve: %v", err)
	}
	added1, err := as.RecordManualScope(task.ID, first)
	if err != nil {
		t.Fatalf("record 1: %v", err)
	}
	if !added1 {
		t.Fatal("first RecordManualScope added=false, want true")
	}
	second, err := as.ResolveScope(TaskScope{TaskID: task.ID, Kind: "subdomain"}, "subdomain", domain, "审批放行", "manual")
	if err != nil {
		t.Fatalf("resolve 2: %v", err)
	}
	added2, err := as.RecordManualScope(task.ID, second)
	if err != nil {
		t.Fatalf("record 2: %v", err)
	}
	if added2 {
		t.Fatal("second RecordManualScope added=true, want false")
	}
	var count int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='subdomain' AND COALESCE(domain,'')=$2`, task.ID, domain).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("row count=%d, want 1", count)
	}
}

// TestRecordManualScopeRejectsUnboundedCIDR 钉住安全复核问题 2：人工授权路径不得把
// 0.0.0.0/0（或 IPv6 的 ::/0）这类「覆盖全地址空间」的网段落成 manual 范围行——否则
// ScopeMatcher 对任何地址都判 In，一次点击永久解除本任务的范围边界。
//
// 判据钉在写入侧：ResolveScope 接受 /0（只校验 ParseCIDR 合法性），RecordManualScope
// 必须自己拒掉，added=false 且不落行。
func TestRecordManualScopeRejectsUnboundedCIDR(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTask("manual scope unbounded cidr", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	as := d.Assets()
	for _, cidr := range []string{"0.0.0.0/0", "::/0"} {
		ts, err := as.ResolveScope(TaskScope{TaskID: task.ID, Kind: "cidr"}, "cidr", cidr, "审批放行", "manual")
		if err != nil {
			// ResolveScope 若在解析层就拒掉，也满足「不落行」的期望。
			continue
		}
		added, rerr := as.RecordManualScope(task.ID, ts)
		if rerr != nil {
			continue
		}
		if added {
			t.Fatalf("RecordManualScope(%s) added=true，want false（/0 覆盖全部地址空间，不得落 manual 行）", cidr)
		}
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND kind='cidr'`, task.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("unbounded cidr rows=%d, want 0", n)
	}
}
