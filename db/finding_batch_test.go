package db

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/notify"
)

// seedBatchFinding 在 taskID 下种一条 finding，返回它的 id。
func seedBatchFinding(t *testing.T, d *DB, taskID int64, name string) int64 {
	t.Helper()
	fid, err := d.AddFinding(taskID, 0, "SQL注入", name, "high", "摘要", "e", "test", nil)
	if err != nil {
		t.Fatalf("种 finding %s: %v", name, err)
	}
	t.Cleanup(func() {
		d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, fid)
		d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, fid)
		d.Exec(`DELETE FROM findings WHERE id=$1`, fid)
	})
	return fid
}

// cleanMissingFindingLedgers 清掉不存在的 finding 留下的账本行。
// 隔离库是共用的：finding_events 无外键，别的用例（含历史运行）可能给这个 id 留过行，
// 不清掉的话「不该留下事件」的断言会被存量污染。
func cleanMissingFindingLedgers(t *testing.T, d *DB, id int64) {
	t.Helper()
	if _, err := d.Exec(`DELETE FROM finding_events WHERE finding_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM notification_events WHERE finding_id=$1`, id); err != nil {
		t.Fatal(err)
	}
}

// TestSetFindingIntakeByMissingFinding 钉住「对不存在的 finding 静默成功」：
// 写入必须报 ErrFindingNotFound，且不往无外键的 finding_events 写孤儿事件。
func TestSetFindingIntakeByMissingFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	const missing int64 = 1 << 40
	cleanMissingFindingLedgers(t, d, missing)
	var before int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1`, missing).Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := d.SetFindingIntakeBy(missing, IntakeEligible, "影响成立", "user"); !errors.Is(err, ErrFindingNotFound) {
		t.Fatalf("不存在的 finding 应报 ErrFindingNotFound，got %v", err)
	}
	var after int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1`, missing).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("不存在的 finding 不该留下时间线事件：before=%d after=%d", before, after)
	}
}

// TestBatchSetFindingStatusTxAndNotify 钉住批量改状态的两条口径：
//   - 时间线与推送事件与状态写入同事务（配了 on_status_change 的渠道能收到推送）；
//   - 不存在的 id 不计入 updated，也不留任何账本行。
func TestBatchSetFindingStatusTxAndNotify(t *testing.T) {
	d := notifyTestDB(t)

	tk, err := d.CreateTask("批量状态测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	f1 := seedBatchFinding(t, d, tk.ID, "批量一")
	f2 := seedBatchFinding(t, d, tk.ID, "批量二")
	const missing int64 = 1 << 40
	cleanMissingFindingLedgers(t, d, missing)

	n, err := d.BatchSetFindingStatus(context.Background(), []int64{f1, f2, missing}, FindingConfirmed)
	if err != nil {
		t.Fatalf("批量改状态: %v", err)
	}
	if n != 2 {
		t.Fatalf("updated 应只数存在的 2 条，got %d", n)
	}

	for _, fid := range []int64{f1, f2} {
		var status string
		if err := d.QueryRow(`SELECT status FROM findings WHERE id=$1`, fid).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if status != FindingConfirmed {
			t.Fatalf("finding %d 状态应已更新为 confirmed，got %q", fid, status)
		}
		// 时间线：一笔 status_changed，from_value 必须是改前的旧状态（复核员指出的
		// 「拿旧状态」正是这条发现的修法要点；写成 status 或空串时这条会红）。
		var events int
		if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1 AND kind='status_changed'`, fid).Scan(&events); err != nil {
			t.Fatal(err)
		}
		if events < 1 {
			t.Fatalf("finding %d 批量改状态应留时间线事件，got %d", fid, events)
		}
		var fromValue, toValue string
		if err := d.QueryRow(`SELECT from_value, to_value FROM finding_events
			WHERE finding_id=$1 AND kind='status_changed' ORDER BY id DESC LIMIT 1`, fid).Scan(&fromValue, &toValue); err != nil {
			t.Fatalf("读 finding %d 的时间线: %v", fid, err)
		}
		if fromValue != FindingPending {
			t.Fatalf("时间线 from_value 应是改前的旧状态 %q，got %q", FindingPending, fromValue)
		}
		if toValue != FindingConfirmed {
			t.Fatalf("时间线 to_value 应是 %q，got %q", FindingConfirmed, toValue)
		}
		// 推送事件：配了 on_status_change 的渠道靠它，缺了就等于收不到推送。
		var snapshot []byte
		if err := d.QueryRow(`SELECT snapshot FROM notification_events WHERE finding_id=$1 AND kind=$2 ORDER BY id DESC LIMIT 1`,
			fid, notify.EventFindingStatusChanged).Scan(&snapshot); err != nil {
			t.Fatalf("finding %d 批量改状态应登记状态变更推送事件: %v", fid, err)
		}
	}
	var orphan int
	if err := d.QueryRow(`SELECT count(*) FROM finding_events WHERE finding_id=$1`, missing).Scan(&orphan); err != nil {
		t.Fatal(err)
	}
	if orphan != 0 {
		t.Fatalf("不存在的 id 不该留下时间线事件，got %d", orphan)
	}
	var orphanNotify int
	if err := d.QueryRow(`SELECT count(*) FROM notification_events WHERE finding_id=$1`, missing).Scan(&orphanNotify); err != nil {
		t.Fatal(err)
	}
	if orphanNotify != 0 {
		t.Fatalf("不存在的 id 不该留下推送事件，got %d", orphanNotify)
	}
}
