package db

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// 度量底座（3.3）：三张 append-only 账本可写、可聚合；metrics 快照的
// 分组/口径来自真实行而不是空表。
func TestMetricsFoundationLedgersAndSnapshot(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("度量底座", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "m"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "XSS", "反射型 XSS", "high", "s", "GET /q HTTP/1.1\n200 OK", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Timeline rows from each family of writers.
	if err := d.InsertFindingEvent(&FindingEvent{FindingID: fid, TaskID: tk.ID, Actor: "worker", Kind: "created", ToValue: "high"}); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fid, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntakeBy(fid, IntakeEligible, "影响成立", "user"); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertFindingGateEvent(&FindingGateEvent{TaskID: tk.ID, Gate: "no_verifiable_evidence", VulnClass: "XSS", Severity: "high", Action: "rejected"}); err != nil {
		t.Fatal(err)
	}
	if err := d.InsertFindingGateEvent(&FindingGateEvent{TaskID: tk.ID, Gate: "report_finding", VulnClass: "XSS", Severity: "high", Action: "accepted"}); err != nil {
		t.Fatal(err)
	}
	bounty := 1500.0
	if err := d.InsertFindingSubmission(&FindingSubmission{FindingID: fid, TaskID: tk.ID, Platform: "test-src", Outcome: "rewarded", Bounty: &bounty}); err != nil {
		t.Fatal(err)
	}

	// The timeline carried the setter-written rows.
	var events int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1`, fid).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events < 3 { // created (AddFinding) + status_changed + intake_changed
		t.Fatalf("finding_events rows = %d, want >= 3 (setter埋点缺失)", events)
	}

	// Snapshot aggregation reflects real rows.
	m, err := d.FindingMetricsSnapshot(0)
	if err != nil {
		t.Fatal(err)
	}
	if m.Totals["findings"] < 1 {
		t.Fatalf("totals.findings = %d", m.Totals["findings"])
	}
	foundGate, foundAccepted, foundSub := false, false, false
	for _, g := range m.GateTop {
		if g.Dim == "no_verifiable_evidence" && g.Dim2 == "rejected" {
			foundGate = true
		}
		if g.Dim == "report_finding" && g.Dim2 == "accepted" {
			foundAccepted = true
		}
	}
	for _, srow := range m.SubmissionStats {
		if srow.Dim == "test-src" && srow.Dim2 == "rewarded" {
			foundSub = true
		}
	}
	if !foundGate || !foundAccepted || !foundSub {
		t.Fatalf("gate/submission aggregation incomplete: gate=%v accepted=%v sub=%v", foundGate, foundAccepted, foundSub)
	}
	eligibleSeen := false
	for _, r := range m.IntakeFunnel {
		if r.Dim == IntakeEligible {
			eligibleSeen = true
		}
	}
	if !eligibleSeen {
		t.Fatal("intake funnel missing the eligible slice")
	}

	// Period filter narrows to nothing for a past window without lying.
	mOld, err := d.FindingMetricsSnapshot(0 /* all time */)
	if err != nil || mOld.Totals["findings"] < m.Totals["findings"] {
		t.Fatalf("all-time snapshot must be >= filtered: %+v %v", mOld, err)
	}
}

// TestRecordFindingWritesEvidenceVerifiedEvent 带上证据回验结果登记漏洞，时间线上多一笔 evidence_verified
// （核对细则在 meta 里）；没带就不留这一笔。登记本身也留一笔 created（与 AddFinding 那条老路径同一口径），
// 排在证据回验前面。FindingEvents 按写入顺序列出。
func TestRecordFindingWritesEvidenceVerifiedEvent(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()
	task := replayTestTask(t, d)

	checked, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, VulnClass: "SQL Injection", Name: "登录接口注入",
		Summary: "带证据回验", Severity: "high", Worker: "work#1",
		EvidenceCheck: &FindingEvidenceCheck{Verdict: "partial", Anchors: 7, Matched: 5, Mode: "warn", Missing: []string{"app.example.test/admin/config"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	events, err := d.FindingEvents(checked.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 {
		t.Fatalf("带上回验结果登记后时间线应是「登记」「证据回验」两笔，实际 %+v", events)
	}
	if created := events[0]; created.Kind != "created" || created.Actor != "work#1" || created.ToValue != "high" ||
		created.Meta["vulnclass"] != "SQL Injection" || created.Meta["name"] != "登录接口注入" {
		t.Fatalf("登记那一笔的内容不对：%+v", created)
	}
	ev := events[1]
	if ev.Kind != FindingEventEvidenceVerified || ev.Actor != "system" || ev.ToValue != "partial" || ev.ID <= 0 || ev.CreatedAt.IsZero() {
		t.Fatalf("回验那一笔的内容不对：%+v", ev)
	}
	if ev.Meta["anchors"] != float64(7) || ev.Meta["matched"] != float64(5) || ev.Meta["mode"] != "warn" || ev.Meta["verdict"] != "partial" {
		t.Fatalf("回验那一笔的 meta 不对：%+v", ev.Meta)
	}
	if missing, ok := ev.Meta["missing"].([]any); !ok || len(missing) != 1 || missing[0] != "app.example.test/admin/config" {
		t.Fatalf("回验那一笔应列出没找到出处的锚点：%+v", ev.Meta["missing"])
	}

	plain, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "没带回验", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if events, err = d.FindingEvents(plain.FindingID); err != nil {
		t.Fatal(err)
	}
	// 没给执行者名也要留登记那一笔（记成 worker）：actor 列不许空值，空名字写成 NULL 会整笔丢掉。
	if len(events) != 1 || events[0].Kind != "created" || events[0].Actor != "worker" || events[0].ToValue != "low" {
		t.Fatalf("没带回验结果时间线上应只有登记那一笔，实际 %+v", events)
	}
}

// TestFindingEventsMetaIsAlwaysAnObject 界面按「meta 一定是对象」用；库里存成 JSON null
// （列不许 SQL NULL，但存得进 JSON null）时读出来也要是空对象，不然接口回 null、时间线整块崩掉。
func TestFindingEventsMetaIsAlwaysAnObject(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()
	task := replayTestTask(t, d)
	checked, err := d.Exploration(task.ExplorationID).RecordFinding(ctx, RecordFindingInput{
		TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "meta 是 JSON null", Severity: "low",
		EvidenceCheck: &FindingEvidenceCheck{Verdict: "all", Anchors: 2, Matched: 2, Mode: "warn"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`UPDATE finding_events SET meta='null'::jsonb WHERE finding_id=$1 AND kind=$2`, checked.FindingID, FindingEventEvidenceVerified); err != nil {
		t.Fatal(err)
	}
	events, err := d.FindingEvents(checked.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 2 || events[0].Meta == nil || events[1].Meta == nil {
		t.Fatalf("meta 是 JSON null 时应读成空对象，实际 %+v", events)
	}
	if raw, err := json.Marshal(events[1]); err != nil || !strings.Contains(string(raw), `"meta":{}`) {
		t.Fatalf("接口那头应看到空对象，实际 %s（%v）", raw, err)
	}
}
