package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/notify"
)

// seedBatchFindings 在隔离库里建一个任务 + n 条 pending finding，返回 finding id 列表。
func seedBatchFindings(t *testing.T, s *Server, n int) (taskID int64, ids []int64) {
	t.Helper()
	task, err := s.m.CreateTask("批量处置 handler 测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(tid) })
	es := s.m.pg.Exploration(task.ExpID)
	for i := 0; i < n; i++ {
		nodeID, err := es.AddNode(db.KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fid, err := s.m.pg.AddFinding(tid, nodeID, "SQL注入", "批量用例", "high", "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, fid)
	}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = s.m.pg.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, id)
			_, _ = s.m.pg.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id)
		}
	})
	return tid, ids
}

// batchFindingStatus 的批量路径必须和单条 patch 一样：状态、处置时间线与
// 状态变更推送事件一起提交，配了 on_status_change 的渠道收得到批量处置推送。
func TestBatchFindingStatusHandlerEmitsTimelineAndNotification(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	_, ids := seedBatchFindings(t, s, 2)

	body, _ := json.Marshal(map[string]any{"ids": ids, "status": "confirmed"})
	rec := request("POST", "/api/exploration/findings/batch-status", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch-status：%d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Updated int64  `json:"updated"`
		Status  string `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Updated != int64(len(ids)) || out.Status != "confirmed" {
		t.Fatalf("batch-status 响应不对：%+v", out)
	}
	for _, id := range ids {
		var status string
		if err := s.m.pg.QueryRow(`SELECT status FROM findings WHERE id=$1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != db.FindingConfirmed {
			t.Fatalf("finding %d 状态应为 confirmed，实际 %q", id, status)
		}
		var fromValue, toValue string
		if err := s.m.pg.QueryRow(`SELECT from_value, to_value FROM finding_events
WHERE finding_id=$1 AND kind='status_changed' ORDER BY id DESC LIMIT 1`, id).Scan(&fromValue, &toValue); err != nil {
			t.Fatalf("finding %d 缺少状态变更时间线: %v", id, err)
		}
		if fromValue != db.FindingPending || toValue != db.FindingConfirmed {
			t.Fatalf("finding %d 时间线应为 pending→confirmed，实际 %q→%q", id, fromValue, toValue)
		}
		var snapshot []byte
		if err := s.m.pg.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2`,
			id, notify.EventFindingStatusChanged).Scan(&snapshot); err != nil {
			t.Fatalf("finding %d 缺少批量处置推送事件: %v", id, err)
		}
		var snap notify.Snapshot
		if err := json.Unmarshal(snapshot, &snap); err != nil {
			t.Fatal(err)
		}
		if snap.ToStatus != db.FindingConfirmed {
			t.Fatalf("finding %d 推送快照目标状态不对：%+v", id, snap)
		}
	}

	// 同值重放：不计入更新行数、不产生新事件。
	rec = request("POST", "/api/exploration/findings/batch-status", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch-status 重放：%d %s", rec.Code, rec.Body.String())
	}
	var replay struct {
		Updated int64 `json:"updated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &replay); err != nil {
		t.Fatal(err)
	}
	if replay.Updated != 0 {
		t.Fatalf("同值重放不应计入更新行数，实际 %d", replay.Updated)
	}
}

// batchFindingIntake 整批一个事务：裁决、rejected 的状态联动与 intake_changed
// 时间线一起提交；中途失败整批回滚，不留半批已裁决的行。
func TestBatchFindingIntakeHandlerIsTransactional(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	_, ids := seedBatchFindings(t, s, 2)

	body, _ := json.Marshal(map[string]any{"ids": ids, "intake_status": "rejected", "intake_reason": "平台不收"})
	rec := request("POST", "/api/exploration/findings/batch-intake", string(body))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch-intake：%d %s", rec.Code, rec.Body.String())
	}
	for _, id := range ids {
		f, err := s.m.pg.GetFinding(id)
		if err != nil || f == nil {
			t.Fatalf("GetFinding(%d): %v %v", id, f, err)
		}
		if f.IntakeStatus != db.IntakeRejected || f.Status != "ignored" {
			t.Fatalf("finding %d rejected 应写入裁决并把 pending 置 ignored：intake=%q status=%q", id, f.IntakeStatus, f.Status)
		}
		var kind string
		if err := s.m.pg.QueryRow(`SELECT kind FROM finding_events WHERE finding_id=$1 AND kind='intake_changed'`, id).Scan(&kind); err != nil {
			t.Fatalf("finding %d 缺少 intake_changed 时间线: %v", id, err)
		}
	}

	// 非法 intake_status 先被白名单挡下（400），一条都不写。
	bad, _ := json.Marshal(map[string]any{"ids": ids, "intake_status": "bogus"})
	rec = request("POST", "/api/exploration/findings/batch-intake", string(bad))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("非法 intake_status 应 400，实际 %d %s", rec.Code, rec.Body.String())
	}
}
