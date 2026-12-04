package db

import "testing"

// TestListUnevaluatedFindingIDs 验证启动扫尾的取数口径：只有 intake_status=
// 'unevaluated'（schema 默认值）的 finding 进入队列；任何已有裁决
// （eligible/rejected/needs_review）的行不再被扫尾重评。
func TestListUnevaluatedFindingIDs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("扫尾测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	es := d.Exploration(tk.ExplorationID)
	mk := func(name string) int64 {
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := d.AddFinding(tk.ID, nodeID, "xss", name, "low", "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fid
	}
	a, b := mk("待扫尾A"), mk("待扫尾B")

	ids, err := d.ListUnevaluatedFindingIDs(50)
	if err != nil {
		t.Fatal(err)
	}
	has := func(id int64) bool {
		for _, v := range ids {
			if v == id {
				return true
			}
		}
		return false
	}
	if !has(a) || !has(b) {
		t.Fatalf("新 finding (a=%d b=%d) 应在 unevaluated 队列, got %v", a, b, ids)
	}

	// 已裁决的行不得再进队列（needs_review 是人工队列，机器不覆盖）。
	if err := d.SetFindingIntake(a, IntakeNeedsReview, "证据不足"); err != nil {
		t.Fatal(err)
	}
	ids, err = d.ListUnevaluatedFindingIDs(50)
	if err != nil {
		t.Fatal(err)
	}
	if has(a) {
		t.Errorf("needs_review 的 finding %d 不应再被扫尾", a)
	}
	if !has(b) {
		t.Errorf("未裁决的 finding %d 应保留在队列", b)
	}

	// 上限：limit 取到的行数不超过 limit。
	if got := len(d.mustList(t, 1)); got != 1 {
		t.Errorf("limit=1 返回 %d 行, want 1", got)
	}
}

func (d *DB) mustList(t *testing.T, limit int) []int64 {
	t.Helper()
	ids, err := d.ListUnevaluatedFindingIDs(limit)
	if err != nil {
		t.Fatal(err)
	}
	return ids
}
