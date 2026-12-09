package db

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// 批量处置（复核工作流）必须与单条处置走同一套语义：状态、处置时间线
// （finding_events）与状态变更推送事件（notification_events）在同一事务里提交。
// 此前 BatchSetFindingStatus 先单独 INSERT 事件（错误用 `_, _ =` 丢弃）再单独
// UPDATE，且完全不登记推送事件——UPDATE 失败会留下假时间线，配了
// on_status_change 的渠道也收不到批量处置推送。
func TestBatchSetFindingStatusEmitsTimelineAndNotification(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	ctx := context.Background()

	tk, err := d.CreateTask("批量处置测试", "目标", nil, 0, 0)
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
		fid, err := d.AddFinding(tk.ID, nodeID, class, class, "high", "s", "e", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		return fid
	}
	a, b := seed("SQL注入"), seed("XSS")
	ids := []int64{a, b}
	t.Cleanup(func() {
		for _, id := range ids {
			_, _ = d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, id)
			_, _ = d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id)
		}
	})

	// 变更前的事件数（落库时各登记了一条 created）。
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id = ANY($1) AND kind='status_changed'`, ids).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if before != 0 {
		t.Fatalf("夹具状态不对：已存在 %d 条 status_changed 事件", before)
	}

	n, err := d.BatchSetFindingStatus(ctx, ids, FindingConfirmed)
	if err != nil {
		t.Fatalf("批量处置失败: %v", err)
	}
	if n != 2 {
		t.Fatalf("应更新 2 条，实际 %d", n)
	}
	for _, id := range ids {
		var status string
		if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, id).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != FindingConfirmed {
			t.Fatalf("finding %d 状态应为 confirmed，实际 %q", id, status)
		}
		// 时间线：每条都有一条 status_changed，from/to 正确。
		var fromValue, toValue string
		if err := d.QueryRow(`SELECT from_value, to_value FROM finding_events
WHERE finding_id=$1 AND kind='status_changed' ORDER BY id DESC LIMIT 1`, id).Scan(&fromValue, &toValue); err != nil {
			t.Fatalf("finding %d 缺少状态变更时间线: %v", id, err)
		}
		if fromValue != FindingPending || toValue != FindingConfirmed {
			t.Fatalf("finding %d 时间线应为 pending→confirmed，实际 %q→%q", id, fromValue, toValue)
		}
		// 推送事件：批量路径也必须登记（此前只有单条 patch 路径登记）。
		var snapshot []byte
		if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2`,
			id, notify.EventFindingStatusChanged).Scan(&snapshot); err != nil {
			t.Fatalf("finding %d 缺少状态变更推送事件: %v", id, err)
		}
		var snap notify.Snapshot
		if err := json.Unmarshal(snapshot, &snap); err != nil {
			t.Fatal(err)
		}
		if snap.FromStatus != FindingPending || snap.ToStatus != FindingConfirmed {
			t.Fatalf("finding %d 推送快照状态流转不对: %s → %s", id, snap.FromStatus, snap.ToStatus)
		}
	}

	// 同值重放：状态没变 → 不登记事件、不计入更新行数（与单条处置一致）。
	var eventsBefore, notifyBefore int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id = ANY($1)`, ids).Scan(&eventsBefore); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id = ANY($1)`, ids).Scan(&notifyBefore); err != nil {
		t.Fatal(err)
	}
	n, err = d.BatchSetFindingStatus(ctx, ids, FindingConfirmed)
	if err != nil {
		t.Fatalf("同值重放失败: %v", err)
	}
	if n != 0 {
		t.Fatalf("同值重放不应计入更新行数，实际 %d", n)
	}
	var eventsAfter, notifyAfter int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id = ANY($1)`, ids).Scan(&eventsAfter); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id = ANY($1)`, ids).Scan(&notifyAfter); err != nil {
		t.Fatal(err)
	}
	if eventsAfter != eventsBefore || notifyAfter != notifyBefore {
		t.Fatalf("同值重放不应产生事件：时间线 %d→%d，推送 %d→%d", eventsBefore, eventsAfter, notifyBefore, notifyAfter)
	}
}

// 批量收录裁决：裁决字段、rejected 联动置 ignored 与 intake_changed 时间线一起落库；
// 非法 intake_status 整批拒绝，一行都不写。
//
// 注意这条用例证明的是「非法状态整批拒绝」，不是「整批一个事务」：非法状态在第一条
// 就被 SetFindingIntakeByTx 的 switch 挡下，把 BatchSetFindingIntakeBy 改成逐 id
// 各自提交也照样绿。「裁决与时间线同事务」由 TestSetFindingIntakeByTxHonorsCallerRollback
// 钉住；「中途真实失败整批回滚」暂无判别用例（见 blockers）。
func TestBatchSetFindingIntakeByRejectsIllegalStatus(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("批量收录测试", "目标", nil, 0, 0)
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
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid) })

	if _, _, err := d.BatchSetFindingIntakeBy(context.Background(), []int64{fid}, IntakeRejected, "平台不收", "user"); err != nil {
		t.Fatalf("批量收录失败: %v", err)
	}
	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.IntakeStatus != IntakeRejected || f.Status != "ignored" {
		t.Fatalf("rejected 应写入裁决并把 pending 置 ignored：intake=%q status=%q", f.IntakeStatus, f.Status)
	}
	var kind string
	if err := d.QueryRow(`SELECT kind FROM finding_events WHERE finding_id=$1 AND kind='intake_changed'`, fid).Scan(&kind); err != nil {
		t.Fatalf("批量收录缺少 intake_changed 时间线: %v", err)
	}

	// 非法状态整批拒绝，一行都不写（校验在事务内逐条做，第一条就挡下）。
	var beforeIntake string
	if err := d.QueryRow(`SELECT intake_status FROM findings WHERE id=$1`, fid).Scan(&beforeIntake); err != nil {
		t.Fatal(err)
	}
	if _, _, err := d.BatchSetFindingIntakeBy(context.Background(), []int64{fid, 999999999}, "bogus", "x", "user"); err == nil {
		t.Fatal("非法 intake_status 应整批报错")
	}
	var afterIntake string
	if err := d.QueryRow(`SELECT intake_status FROM findings WHERE id=$1`, fid).Scan(&afterIntake); err != nil {
		t.Fatal(err)
	}
	if afterIntake != beforeIntake {
		t.Fatalf("批量失败不应留下半批：intake_status 被改成 %q（原 %q）", afterIntake, beforeIntake)
	}
}

// 裁决写入必须走调用方的事务：SetFindingIntakeByTx 在外部事务里写，调用方回滚后
// 库里的行必须回到原样。若它退化成 d.Exec（自动提交），回滚就拦不住——这正是
// 「批量收录逐条各写各的、失败留半批」那条缺陷的根源。
func TestSetFindingIntakeByTxHonorsCallerRollback(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("收录事务回滚测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	es := d.Exploration(tk.ExplorationID)
	nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": "x"}, 5, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(tk.ID, nodeID, "CORS", "CORS", "medium", "s", "e", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid) })

	ctx := context.Background()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := SetFindingIntakeByTx(ctx, tx, fid, IntakeRejected, "平台不收", "user"); err != nil {
		tx.Rollback()
		t.Fatal(err)
	}
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	f, err := d.GetFinding(fid)
	if err != nil || f == nil {
		t.Fatalf("GetFinding: %v %v", f, err)
	}
	if f.IntakeStatus != IntakeUnevaluated || f.Status != FindingPending {
		t.Fatalf("调用方回滚后不应留下裁决：intake=%q status=%q", f.IntakeStatus, f.Status)
	}
	var events int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1 AND kind='intake_changed'`, fid).Scan(&events); err != nil {
		t.Fatal(err)
	}
	if events != 0 {
		t.Fatalf("调用方回滚后不应留下 intake_changed 时间线，实际 %d 条", events)
	}
}
