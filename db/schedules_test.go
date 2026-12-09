package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// TestUpdateTaskScheduleRejectsMissingOrDeletedTask 编辑计划的绑定重建必须和新建走同一套
// 「任务存在且未软删」校验：软删只 UPDATE，FK 仍然满足，旧实现会把已删任务静默绑上；
// 真正不存在的 ID 则撞 FK、把整单事务（含其它字段的合法修改）一起回滚。
func TestUpdateTaskScheduleRejectsMissingOrDeletedTask(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	stamp := time.Now().UnixNano()
	live, err := d.CreateTask(fmt.Sprintf("schedule-live-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	deleted, err := d.CreateTask(fmt.Sprintf("schedule-deleted-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, deleted.ID)
		_ = d.DeleteTask(live.ID)
		_ = d.DeleteTask(deleted.ID)
	}()

	in := TaskScheduleInput{
		Name:         fmt.Sprintf("schedule-%d", stamp),
		Enabled:      true,
		TimezoneMode: "beijing",
		ScheduleType: "weekly",
		Weekdays:     []int{1, 2},
		StartTime:    "09:00",
		EndTime:      "18:00",
		TaskIDs:      []int64{live.ID},
	}
	created, err := d.CreateTaskSchedule(in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer d.DeleteTaskSchedule(created.ID)

	// 软删任务：必须报「任务 #x 不存在」，而不是静默绑定。
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, deleted.ID); err != nil {
		t.Fatal(err)
	}
	rename := in
	rename.Name = fmt.Sprintf("schedule-renamed-%d", stamp)
	rename.TaskIDs = []int64{deleted.ID}
	_, err = d.UpdateTaskSchedule(created.ID, rename)
	if err == nil {
		t.Fatal("绑定已软删的任务应报错")
	}
	if !strings.Contains(err.Error(), fmt.Sprintf("任务 #%d 不存在", deleted.ID)) {
		t.Fatalf("错误信息应为「任务 #%d 不存在」，实际 %v", deleted.ID, err)
	}

	// 真正不存在的 ID：同样是这条消息（不是 FK 违反），且整单不生效。
	rename.TaskIDs = []int64{deleted.ID + 1_000_000_000}
	_, err = d.UpdateTaskSchedule(created.ID, rename)
	if err == nil {
		t.Fatal("绑定不存在的任务应报错")
	}
	if !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("不存在的 ID 也应返回同一条「任务 #x 不存在」，实际 %v", err)
	}
	after, err := d.GetTaskSchedule(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != created.Name {
		t.Fatalf("失败的编辑不应改掉计划名：%q → %q", created.Name, after.Name)
	}
	if len(after.TaskIDs) != 1 || after.TaskIDs[0] != live.ID {
		t.Fatalf("失败的编辑不应改动绑定：%v", after.TaskIDs)
	}

	// 合法编辑照常生效（校验不误伤）。
	rename.TaskIDs = []int64{live.ID}
	if _, err := d.UpdateTaskSchedule(created.ID, rename); err != nil {
		t.Fatalf("合法编辑应成功: %v", err)
	}
	after, err = d.GetTaskSchedule(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != rename.Name {
		t.Fatalf("合法编辑未生效：name=%q", after.Name)
	}
}

// TestUpdateTaskScheduleKeepsAlreadyBoundArchivedTask 归档只把 tasks 行 UPDATE 成
// deleted_at=now()，不清 task_schedule_tasks；前端任务选择器只列未删任务，回填的
// task_ids 里那个已归档 id 没有勾选框可取消。所以编辑时只有「本次新出现的死 id」该拒绝，
// 本计划已绑着的已归档 id 必须放行（否则老数据上改名字/时间/绑定会永远 400）。
func TestUpdateTaskScheduleKeepsAlreadyBoundArchivedTask(t *testing.T) {
	d, _, _ := testSetup(t)
	defer d.Close()

	stamp := time.Now().UnixNano()
	archived, err := d.CreateTask(fmt.Sprintf("schedule-archived-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	live, err := d.CreateTask(fmt.Sprintf("schedule-keep-live-%d", stamp), "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`UPDATE tasks SET deleted_at=NULL WHERE id=$1`, archived.ID)
		_ = d.DeleteTask(live.ID)
		_ = d.DeleteTask(archived.ID)
	}()

	in := TaskScheduleInput{
		Name:         fmt.Sprintf("schedule-keep-%d", stamp),
		Enabled:      true,
		TimezoneMode: "beijing",
		ScheduleType: "weekly",
		Weekdays:     []int{1, 2},
		StartTime:    "09:00",
		EndTime:      "18:00",
		TaskIDs:      []int64{archived.ID},
	}
	created, err := d.CreateTaskSchedule(in)
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	defer d.DeleteTaskSchedule(created.ID)

	// 归档（软删）已绑定的任务：绑定行仍留在 task_schedule_tasks 里。
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, archived.ID); err != nil {
		t.Fatal(err)
	}

	// 原样回填那个已归档 id 去改名字：必须成功（这是老数据上的正常编辑）。
	rename := in
	rename.Name = fmt.Sprintf("schedule-keep-renamed-%d", stamp)
	rename.TaskIDs = []int64{archived.ID}
	if _, err := d.UpdateTaskSchedule(created.ID, rename); err != nil {
		t.Fatalf("原样回填已归档绑定不应阻止编辑: %v", err)
	}
	after, err := d.GetTaskSchedule(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Name != rename.Name {
		t.Fatalf("编辑未生效：name=%q", after.Name)
	}
	if len(after.TaskIDs) != 1 || after.TaskIDs[0] != archived.ID {
		t.Fatalf("已归档绑定应原样保留：%v", after.TaskIDs)
	}

	// 但本次新出现的死 id 仍要拒绝（含已归档与根本不存在的）。
	rename.TaskIDs = []int64{archived.ID, live.ID + 1_000_000_000}
	if _, err := d.UpdateTaskSchedule(created.ID, rename); err == nil {
		t.Fatal("新绑一个不存在的任务应报错")
	} else if !strings.Contains(err.Error(), "不存在") {
		t.Fatalf("错误信息应为「任务 #x 不存在」，实际 %v", err)
	}
	after, err = d.GetTaskSchedule(created.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(after.TaskIDs) != 1 || after.TaskIDs[0] != archived.ID {
		t.Fatalf("失败的编辑不应改动绑定：%v", after.TaskIDs)
	}
}
