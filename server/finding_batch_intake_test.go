package server

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// TestBatchFindingIntakeCountsOnlyExisting 钉住批量收录裁决端点：不存在的 id 不能算进
// updated（此前逐 id 调用并无条件 updated++，对任意不存在 id 也回 200 且计入 updated）。
func TestBatchFindingIntakeCountsOnlyExisting(t *testing.T) {
	f := newEngagementFixture(t)
	task := f.createTask(t, `{"description":"批量收录计数","goal":"g"}`)
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatalf("任务 id %q：%v", task.ID, err)
	}

	es := f.d.Exploration(explorationIDOf(t, f, tid))
	fid, err := es.RecordFinding(context.Background(), db.RecordFindingInput{
		TaskID: tid, Worker: "test", VulnClass: "SQL注入", Name: "批量收录",
		Severity: "high", Summary: "摘要",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		f.d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid.FindingID)
		f.d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid.FindingID)
		f.d.Exec(`DELETE FROM findings WHERE id=$1`, fid.FindingID)
	})

	const missing int64 = 1 << 40
	body, _ := json.Marshal(map[string]any{
		"ids":           []int64{fid.FindingID, missing},
		"intake_status": "eligible",
		"intake_reason": "影响成立",
	})
	code, raw := f.do("POST", "/api/exploration/findings/batch-intake", string(body))
	if code != 200 {
		t.Fatalf("got %d %s", code, raw)
	}
	var resp struct {
		Updated int64   `json:"updated"`
		Missing []int64 `json:"missing"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		t.Fatalf("响应不是 JSON：%v %s", err, raw)
	}
	if resp.Updated != 1 {
		t.Fatalf("updated 应只数存在的 1 条，got %d (%s)", resp.Updated, raw)
	}
	if len(resp.Missing) != 1 || resp.Missing[0] != missing {
		t.Fatalf("不存在的 id 应单列返回，got %+v", resp.Missing)
	}
	// 回查那条存在的 finding：intake_status 必须真的落成 eligible。只断言 updated 计数时，
	// UPDATE 写错列（比如漏了 intake_status）用例仍会绿。
	var status, reason string
	if err := f.d.QueryRow(`SELECT intake_status, coalesce(intake_reason,'') FROM findings WHERE id=$1`, fid.FindingID).
		Scan(&status, &reason); err != nil {
		t.Fatalf("回查 finding %d: %v", fid.FindingID, err)
	}
	if status != db.IntakeEligible {
		t.Fatalf("intake_status 应落成 %q，got %q", db.IntakeEligible, status)
	}
	if reason != "影响成立" {
		t.Fatalf("intake_reason 应落成 %q，got %q", "影响成立", reason)
	}
}
