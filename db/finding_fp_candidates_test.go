package db

import (
	"strings"
	"testing"
)

// B-2 假点库回写闭环（下半）：retester 判 not_reproduced 时，候选自动登记进
// finding_fp_candidates（append-only）。这张表只是「待人工确认」队列——
// 机器永不直接改 skills/clown-src/知识库/false-positive-cases.md（人工判别
// 手册，机器直写会污染判例）。
func TestRetestNotReproducedRegistersFPCandidate(t *testing.T) {
	d, fid := retestDB(t)
	if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
		t.Fatal(err)
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "fp probe")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(t.Context(), c.ID, "not_reproduced",
		"反射型XSS无回显，PoC 前置齐备未复现", "对照请求 200，响应无注入痕迹"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	cands, err := d.ListFindingFPCandidates(10)
	if err != nil {
		t.Fatal(err)
	}
	var got *FindingFPCandidate
	for i := range cands {
		if cands[i].FindingID == fid {
			got = &cands[i]
		}
	}
	if got == nil {
		t.Fatalf("not_reproduced 后应登记假点候选, finding=%d cands=%+v", fid, cands)
	}
	if got.Source != "retester_not_reproduced" {
		t.Errorf("source = %q, want retester_not_reproduced", got.Source)
	}
	if got.VulnClass != "retest-test" {
		t.Errorf("vulnclass = %q, want 取自 findings 行", got.VulnClass)
	}
	if !strings.Contains(got.Reason, "未复现") {
		t.Errorf("reason 应含复测结论摘要, got %q", got.Reason)
	}
	if !strings.Contains(got.EvidenceSummary, "对照请求") {
		t.Errorf("evidence_summary 应含复测证据, got %q", got.EvidenceSummary)
	}
	if got.RetestID == nil || *got.RetestID != r.ID {
		t.Errorf("retest_id = %v, want %d", got.RetestID, r.ID)
	}
}

// fixed 不登记候选：复测确认修复≠假点模式，队列不得混入。
func TestRetestFixedRegistersNoFPCandidate(t *testing.T) {
	d, fid := retestDB(t)
	if _, err := d.SetFindingStatus(fid, FindingInProgress); err != nil {
		t.Fatal(err)
	}
	r, c, _, err := d.CreateFindingRetest(t.Context(), fid, "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.StartFindingRetest(t.Context(), r.ID); err != nil {
		t.Fatal(err)
	}
	if err := d.RecordFindingRetestResult(t.Context(), c.ID, "fixed", "已修复", "验证通过"); err != nil {
		t.Fatal(err)
	}
	if err := d.FinishFindingRetest(r.ID, "completed", ""); err != nil {
		t.Fatal(err)
	}
	for _, cand := range mustListCands(t, d) {
		if cand.FindingID == fid {
			t.Fatalf("fixed 不应登记假点候选: %+v", cand)
		}
	}
}

func TestInsertFindingFPCandidateTruncates(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	long := strings.Repeat("长", 9000)
	if err := d.InsertFindingFPCandidate(&FindingFPCandidate{
		FindingID: 999999, VulnClass: "xss", Source: "intake_rejected",
		Reason: long, EvidenceSummary: long,
	}); err != nil {
		t.Fatal(err)
	}
	cands := mustListCands(t, d)
	var got *FindingFPCandidate
	for i := range cands {
		if cands[i].FindingID == 999999 {
			got = &cands[i]
		}
	}
	if got == nil {
		t.Fatal("候选未落库")
	}
	if runes := len([]rune(got.Reason)); runes > 2000 {
		t.Errorf("reason %d runes, want ≤2000（超长截断）", runes)
	}
	if runes := len([]rune(got.EvidenceSummary)); runes > 4000 {
		t.Errorf("evidence_summary %d runes, want ≤4000", runes)
	}
}

func mustListCands(t *testing.T, d *DB) []FindingFPCandidate {
	t.Helper()
	cands, err := d.ListFindingFPCandidates(200)
	if err != nil {
		t.Fatal(err)
	}
	return cands
}
