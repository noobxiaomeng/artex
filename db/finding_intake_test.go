package db

import "testing"

// TestSetFindingIntake 验证 SRC 收录裁决写入与 rejected 联动置 ignored：
// intake_status 独立于处置状态，但 rejected（平台不收）应把 pending 的处置
// 状态同步为 ignored，避免不收录项继续留在默认待提交池。
func TestSetFindingIntake(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("收录裁决测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "CORS", "CORS 配置错误", "medium", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// rejected：裁决写入 + pending→ignored 联动。
	if err := d.SetFindingIntake(fid, IntakeRejected, "无敏感数据证明的 CORS 配置，平台不收"); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("get finding: %v %v", f, err)
	}
	if f.IntakeStatus != IntakeRejected {
		t.Errorf("intake_status = %q, want rejected", f.IntakeStatus)
	}
	if f.Status != "ignored" {
		t.Errorf("rejected 应把 pending 置 ignored，got %q", f.Status)
	}

	// eligible：改判合格应撤销自动置的 ignored（回退 pending），不再永久固化。
	if err := d.SetFindingIntake(fid, IntakeEligible, "影响成立"); err != nil {
		t.Fatal(err)
	}
	f, _ = d.GetFinding(fid)
	if f.IntakeStatus != IntakeEligible || f.Status != "pending" {
		t.Errorf("eligible 应撤销自动 ignored 回退 pending：intake=%q status=%q", f.IntakeStatus, f.Status)
	}

	// 人工显式置的 ignored 不受改判影响：人工决定优先，eligible 不得回退。
	if _, err := d.SetFindingStatus(fid, "ignored"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntake(fid, IntakeEligible, "再次改判"); err != nil {
		t.Fatal(err)
	}
	f, _ = d.GetFinding(fid)
	if f.Status != "ignored" {
		t.Errorf("人工 ignored 不应被 eligible 回退：status=%q", f.Status)
	}

	// 非法状态拒绝。
	if err := d.SetFindingIntake(fid, "bogus", ""); err == nil {
		t.Error("非法 intake_status 应报错")
	}
}

// TestListFindingsForSRCExport 验证 SRC 导出门禁：rejected/needs_review 与
// ignored/false_positive 不进 SRC 工单；普通导出不受影响。
func TestListFindingsForSRCExport(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("SRC 导出门禁测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	seed := func(class string) int64 {
		t.Helper()
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := d.AddFinding(tk.ID, nodeID, class, class, "medium", "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fid
	}
	fEligible := seed("RCE")
	fRejected := seed("CORS")
	fNeeds := seed("堆栈泄露")
	fIgnored := seed("信息泄露")

	if err := d.SetFindingIntake(fEligible, IntakeEligible, "影响成立"); err != nil {
		t.Fatal(err)
	}
	// Codex 2026-11-13: SRC 导出现在要求 eligible + 报告非空 + 报告版本=证据版本。
	// 给 eligible finding 补一份匹配当前证据版本的报告，使其满足新的导出条件。
	if _, err := d.SetFindingReportByNodeID(nodeIDOf(t, d, fEligible), "报告正文"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntake(fRejected, IntakeRejected, "平台不收"); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntake(fNeeds, IntakeNeedsReview, "证据不足"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(fIgnored, "ignored"); err != nil {
		t.Fatal(err)
	}

	ids := []int64{fEligible, fRejected, fNeeds, fIgnored}
	plain, err := d.ListFindingsForExport(FindingFilter{}, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(plain) != 4 {
		t.Errorf("普通导出应含全部 4 条，got %d", len(plain))
	}
	src, err := d.ListFindingsForSRCExport(FindingFilter{}, ids)
	if err != nil {
		t.Fatal(err)
	}
	if len(src) != 1 || src[0].ID != fEligible {
		t.Errorf("SRC 导出应只剩 eligible 且报告完整的 1 条（id=%d），got %d 条", fEligible, len(src))
	}
}

// nodeIDOf 通过 finding id 反查其 exploration node id（测试辅助）。
func nodeIDOf(t *testing.T, d *DB, findingID int64) int64 {
	t.Helper()
	f, err := d.GetFinding(findingID)
	if err != nil || f == nil {
		t.Fatalf("GetFinding(%d): %v", findingID, err)
	}
	if f.NodeID == nil {
		t.Fatalf("finding %d has nil node_id", findingID)
	}
	return *f.NodeID
}
