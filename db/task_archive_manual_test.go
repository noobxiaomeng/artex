package db

import (
	"context"
	"errors"
	"testing"
)

// TestQueueTaskArchiveRejectsManualData 钉住「任务有人工数据时不允许归档」。
// 归档恢复会 DELETE FROM findings 触发六张子表级联删除，但快照里没有这些子表的数据——
// 归档等于丢人工数据。有复测 / 案例 / 建议 / 工作流记录的任务应被拒绝归档。
func TestQueueTaskArchiveRejectsManualData(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	// 建任务并暂停
	task, err := d.CreateTask("manual data archive test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil)
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatalf("暂停任务失败：%v", err)
	}

	// 建 finding
	findingID, err := d.AddFinding(task.ID, 0, "test", "test finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}

	// 建复测记录（人工数据）
	_, _, _, err = d.CreateFindingRetest(context.Background(), findingID, "retest note")
	if err != nil {
		t.Fatal(err)
	}

	// 归档应被拒绝
	_, err = d.QueueTaskArchive(task.ID)
	if err == nil {
		t.Errorf("有复测记录的任务被允许归档（会丢人工数据）")
	} else if !errors.Is(err, ErrTaskArchiveIneligible) {
		t.Errorf("归档被拒但错误类型不对：%v", err)
	}
}

func TestQueueTaskArchiveRejectsEveryManualDataKind(t *testing.T) {
	cases := []struct {
		name string
		add  func(*DB, int64, int64, int64) error
	}{
		{name: "复测", add: func(d *DB, _ int64, fid, _ int64) error {
			_, _, _, err := d.CreateFindingRetest(t.Context(), fid, "manual")
			return err
		}},
		{name: "案例成员", add: func(d *DB, taskID int64, fid, other int64) error {
			var cid int64
			if err := d.QueryRow(`INSERT INTO finding_cases(task_id,origin_task_id,title,reason) VALUES($1,$1,'case','evidence') RETURNING id`, taskID).Scan(&cid); err != nil {
				return err
			}
			_, err := d.Exec(`INSERT INTO finding_case_members(finding_id,case_id) VALUES($1,$2)`, fid, cid)
			return err
		}},
		{name: "案例事件", add: func(d *DB, taskID int64, fid, other int64) error {
			_, err := d.Exec(`INSERT INTO finding_cases(task_id,origin_task_id,title,reason) VALUES($1,$1,'case','evidence')`, taskID)
			if err != nil {
				return err
			}
			_, err = d.Exec(`INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids) SELECT id,'note','human','manual','[]' FROM finding_cases WHERE task_id=$1`, taskID)
			return err
		}},
		{name: "案例建议", add: func(d *DB, taskID int64, fid, other int64) error {
			_, err := d.SuggestFindingCase(t.Context(), taskID, []int64{fid, other}, "suggestion", "possible duplicate")
			return err
		}},
		{name: "交付覆盖", add: func(d *DB, _ int64, fid, _ int64) error {
			return d.SetFindingDeliveryOverride(t.Context(), fid, FindingDeliveryOverride{Title: "manual title"})
		}},
		{name: "归并否决", add: func(d *DB, taskID int64, fid, other int64) error {
			_, err := d.Exec(`INSERT INTO finding_case_blocks(left_id,right_id,reason) VALUES($1,$2,'not a duplicate')`, fid, other)
			return err
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, err := Open(testDSN(t))
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			task, err := d.CreateTask("manual archive "+tc.name, "goal", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil)
			fid, err := d.AddFinding(task.ID, 0, "test", "one", "high", "summary", "evidence", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			other, err := d.AddFinding(task.ID, 0, "test", "other", "high", "summary", "evidence", "worker", nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := tc.add(d, task.ID, fid, other); err != nil {
				t.Fatalf("准备人工数据：%v", err)
			}
			if err := d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			if _, err := d.QueueTaskArchive(task.ID); !errors.Is(err, ErrTaskArchiveIneligible) {
				t.Fatalf("有%s的任务应拒绝归档，err=%v", tc.name, err)
			}
		})
	}
}

func TestCompleteTaskArchiveRechecksManualDataAfterQueue(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("archive enqueue window", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil)
	fid, err := d.AddFinding(task.ID, 0, "test", "finding", "high", "summary", "evidence", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil || claimed == nil {
		t.Fatalf("领取归档：%v", err)
	}
	// 这是旧实现实际会丢的数据窗口：入队时没有，真正完成前另一入口写入。
	if err := d.SetFindingDeliveryOverride(t.Context(), fid, FindingDeliveryOverride{Title: "written after queue"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snapshot, "unused", "fixture", 1, 1); !errors.Is(err, ErrTaskArchiveIneligible) {
		t.Fatalf("完成归档应拒绝新增人工数据并回滚，err=%v", err)
	}
	var findings, overrides int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&findings); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`SELECT count(*) FROM finding_delivery_overrides WHERE finding_id=$1`, fid).Scan(&overrides); err != nil {
		t.Fatal(err)
	}
	if findings != 1 || overrides != 1 {
		t.Fatalf("回滚后 findings=%d overrides=%d，均应保留", findings, overrides)
	}
}

func TestQueueTaskArchiveAllowsCleanTask(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()

	task, err := d.CreateTask("clean archive test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTaskCascadePrepared(task.ID, true, true, true, nil)
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatalf("暂停任务失败：%v", err)
	}

	// 没有人工数据，归档应通过
	_, err = d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Errorf("没有人工数据的任务归档被拒：%v", err)
	}
}
