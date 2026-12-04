package db

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

// TestListTasksScanRoundtrip 防"scan 列平衡"事故回归（2026-11-12 事故：
// taskCols 加 mode 列时 scanTask 误删 QueuedAt 参数 → 31 列 vs 30 参 →
// LoadExisting 全败 → 运行中的 ARTEX 看起来"任务/配置全部消失"）。
// 本测试强制走 ListTasks 的全列 scan 路径——列数不匹配会在这里直接炸出。
func TestListTasksScanRoundtrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	tk, err := d.CreateTask("scan 回归任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)

	found := false
	tasks, err := d.ListTasks()
	if err != nil {
		t.Fatalf("ListTasks: %v（scan 列不平衡的典型症状）", err)
	}
	for _, x := range tasks {
		if x.ID == tk.ID {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("新建任务 %d 未出现在 ListTasks 结果中", tk.ID)
	}
}

// TestTaskMode 验证任务模式（standard|src）：创建带 mode、读取回显、运行中切换、
// 非法值拒绝。SRC 模式的低危闸/纪律注入在 server/agent 层，这里锁数据层语义。
func TestTaskMode(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	// 1) 创建时带 mode=src。
	tk, err := d.CreateTaskWithOptions("SRC 模式任务", "目标", TaskCreateOptions{Mode: "src"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk.ID)
	if got, err := d.GetTaskMode(tk.ID); err != nil || got != "src" {
		t.Errorf("创建带 src：got %q err=%v，want src", got, err)
	}

	// 2) 默认创建 = standard。
	tk2, err := d.CreateTask("标准任务", "目标", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(tk2.ID)
	if got, err := d.GetTaskMode(tk2.ID); err != nil || got != "standard" {
		t.Errorf("默认创建：got %q err=%v，want standard", got, err)
	}

	// 3) 运行中切换 src→standard→src（下一 run 生效语义的数据层保证）。
	for _, m := range []string{"standard", "src"} {
		if err := d.SetTaskMode(tk.ID, m); err != nil {
			t.Fatal(err)
		}
		if got, _ := d.GetTaskMode(tk.ID); got != m {
			t.Errorf("切换后 got %q，want %q", got, m)
		}
	}

	// 4) 非法值拒绝。
	if err := d.SetTaskMode(tk.ID, "yolo"); err == nil {
		t.Error("非法 mode 应报错")
	}
}

// TestSetTaskModeRefusesNonSrcGeneralProfile 老接口切模式是「换到 src 或 general 档」的
// 兼容垫片，不是换档通道。已挂 redteam 的任务调它等于「静默从红队档降级」，必须被拒：
// 档位、快照、mode 三样都不许动。带确认的换档只能走路 /tasks/{id}/profile（任务 15）。
func TestSetTaskModeRefusesNonSrcGeneralProfile(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("红队任务", "验证旧接口不得降档", TaskCreateOptions{Profile: "redteam"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	before, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("GetTaskProfile: %v", err)
	}
	beforeMode, err := d.GetTaskMode(task.ID)
	if err != nil {
		t.Fatal(err)
	}

	err = d.SetTaskMode(task.ID, "src")
	if !errors.Is(err, ErrTaskModeProfileLocked) {
		t.Fatalf("redteam 任务切 mode=src：err = %v，want ErrTaskModeProfileLocked", err)
	}
	if err := d.SetTaskMode(task.ID, "standard"); !errors.Is(err, ErrTaskModeProfileLocked) {
		t.Fatalf("redteam 任务切 mode=standard：err = %v，want ErrTaskModeProfileLocked", err)
	}

	after, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("被拒后 GetTaskProfile 出错（档位/快照被动过？）：%v", err)
	}
	if after.Key != before.Key || after.Stance != before.Stance {
		t.Fatalf("被拒后 profile/stance = %q/%q，want %q/%q", after.Key, after.Stance, before.Key, before.Stance)
	}
	if !bytes.Equal(bytes.TrimSpace(after.Snapshot), bytes.TrimSpace(before.Snapshot)) {
		t.Fatalf("被拒后快照被改写：\n got %s\nwant %s", after.Snapshot, before.Snapshot)
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != beforeMode {
		t.Fatalf("被拒后 mode = %q err=%v，want %q", got, err, beforeMode)
	}
}

// TestSetTaskModeSameProfileKeepsSnapshot 目标档位与当前档位相同时不重新生成快照：
// 已挂档位的快照按版本钉住，重放一次老接口不该把它换成内嵌 yaml 的当前版本。
func TestSetTaskModeSameProfileKeepsSnapshot(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("同档重放任务", "验证快照不重建", TaskCreateOptions{Profile: "src"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	// 把快照版本改成一个与内嵌定义不同的值，模拟「任务挂的是旧版本快照」。
	var raw map[string]any
	beforeRow, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(beforeRow.ProfileSnapshot, &raw); err != nil {
		t.Fatal(err)
	}
	raw["version"] = "pinned-before-switch"
	pinned, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, task.ID, string(pinned)); err != nil {
		t.Fatal(err)
	}

	if err := d.SetTaskMode(task.ID, "src"); err != nil {
		t.Fatalf("同档重放 SetTaskMode: %v", err)
	}
	afterRow, err := d.GetTask(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got := ProfileVersionFromSnapshot(afterRow.ProfileSnapshot); got != "pinned-before-switch" {
		t.Fatalf("同档重放后快照 version = %q，want pinned-before-switch（按版本钉住的快照被重建了）", got)
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != "src" {
		t.Fatalf("同档重放后 mode = %q err=%v，want src", got, err)
	}
	if afterRow.Profile != "src" {
		t.Fatalf("同档重放后 profile = %q，want src", afterRow.Profile)
	}
}

// TestSetTaskModeRepairsModeMirror 档位已是 src/general 但 mode 镜像漂了时，老接口要把它
// 修回一致；同时不该顺手重建快照（档位本身没变）。
func TestSetTaskModeRepairsModeMirror(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("镜像漂移任务", "验证 mode 修回", TaskCreateOptions{Profile: "src"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`UPDATE tasks SET mode='standard' WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	if err := d.SetTaskMode(task.ID, "src"); err != nil {
		t.Fatalf("SetTaskMode: %v", err)
	}
	if got, err := d.GetTaskMode(task.ID); err != nil || got != "src" {
		t.Fatalf("修回后 mode = %q err=%v，want src", got, err)
	}
}

// TestSetTaskModeBrokenSnapshotRefused 档位是 src/general 但快照坏了：老接口不静默修好它
// （那会把「按版本钉住」换成内嵌 yaml 当前版本），也不许写任何一列。
func TestSetTaskModeBrokenSnapshotRefused(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	defer d.Close()

	task, err := d.CreateTaskWithOptions("坏快照任务", "验证不静默修复", TaskCreateOptions{Profile: "src"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatal(err)
	}

	if err := d.SetTaskMode(task.ID, "src"); !errors.Is(err, ErrTaskProfileSnapshotMissing) {
		t.Fatalf("坏快照下 SetTaskMode err = %v，want ErrTaskProfileSnapshotMissing", err)
	}
	var snapshot string
	var profile string
	if err := d.QueryRow(`SELECT profile, profile_snapshot::text FROM tasks WHERE id=$1`, task.ID).Scan(&profile, &snapshot); err != nil {
		t.Fatal(err)
	}
	if profile != "src" || snapshot != "{}" {
		t.Fatalf("被拒后 profile/snapshot = %q/%s，want src/{}", profile, snapshot)
	}
}
