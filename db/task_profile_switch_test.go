package db

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/taskprofile"
)

// 本文件钉住任务 15 的数据层换档（SwitchTaskProfile）与告知取用（TakeProfileSwitchNotice）
// 的全部语义：审计同事务、告知只保留最新、未知档位一字不写、同档幂等、冻结复核、坏快照可修。
// 每条用例自建自清（CreateTaskWithOptions 建自己的任务、t.Cleanup 删行），只 UPDATE 本用例
// 自己的行，能在同一个 artex_test 库反复跑、不依赖顺序。

func openSwitchTask(t *testing.T, opts TaskCreateOptions) (*DB, int64) {
	t.Helper()
	d := openProfileTestDB(t)
	task, err := d.CreateTaskWithOptions("换档任务", "验证换档与告知", opts)
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return d, task.ID
}

func switchNoticeColumn(t *testing.T, d *DB, id int64) string {
	t.Helper()
	var notice string
	if err := d.QueryRow(`SELECT COALESCE(profile_switch_notice,'') FROM tasks WHERE id=$1`, id).Scan(&notice); err != nil {
		t.Fatalf("读取告知列: %v", err)
	}
	return notice
}

func switchAuditCount(t *testing.T, d *DB, id int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_profile_switches WHERE task_id=$1`, id).Scan(&n); err != nil {
		t.Fatalf("统计审计行: %v", err)
	}
	return n
}

// switchProfileCols 直读库里的档位四列（含快照原文），作为「什么都没写」的判据。
func switchProfileCols(t *testing.T, d *DB, id int64) (profile, stance, mode, snapshot string) {
	t.Helper()
	err := d.QueryRow(`SELECT COALESCE(profile,''), COALESCE(stance,''), COALESCE(mode,''),
 COALESCE(profile_snapshot,'{}'::jsonb)::text
FROM tasks WHERE id=$1`, id).Scan(&profile, &stance, &mode, &snapshot)
	if err != nil {
		t.Fatalf("读取档位列: %v", err)
	}
	return profile, stance, mode, snapshot
}

// TestSwitchTaskProfileWritesAuditAndNotice general(standard) → redteam(standard)：返回 Changed=true，
// 审计与告知同事务落地，快照可解、mode 镜像不变、口径原样保留。
func TestSwitchTaskProfileWritesAuditAndNotice(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})

	res, err := d.SwitchTaskProfile(id, "redteam", "standard", "human")
	if err != nil {
		t.Fatalf("SwitchTaskProfile: %v", err)
	}
	if res == nil || !res.Changed {
		t.Fatalf("res = %+v，want Changed=true", res)
	}
	if res.FromProfile != "general" || res.ToProfile != "redteam" {
		t.Fatalf("From/To = %q/%q，want general/redteam", res.FromProfile, res.ToProfile)
	}
	if res.FromVersion == "" || res.ToVersion == "" {
		t.Fatalf("两端 version 都应非空：from=%q to=%q", res.FromVersion, res.ToVersion)
	}
	if res.Actor != "human" {
		t.Fatalf("actor = %q，want human", res.Actor)
	}

	profile, stance, mode, snap := switchProfileCols(t, d, id)
	if profile != "redteam" || stance != "standard" || mode != "standard" {
		t.Fatalf("回读 profile/stance/mode = %q/%q/%q，want redteam/standard/standard", profile, stance, mode)
	}
	snapshot, err := UnmarshalProfileSnapshot([]byte(snap))
	if err != nil {
		t.Fatalf("换档后快照不可解: %v", err)
	}
	if snapshot.Key != "redteam" {
		t.Fatalf("快照 Key = %q，want redteam", snapshot.Key)
	}
	notice := switchNoticeColumn(t, d, id)
	// 两端的档名按定义里的 name 原样写。写全「从「通用」换到「红队（内网）」」而不是只查「通用」：
	// 旧的叫法「通用渗透」里也有「通用」两个字，只查子串的话改回旧叫法也发现不了。
	if !strings.Contains(notice, "从「通用」换到「红队（内网）」") {
		t.Fatalf("告知列 = %q，应写明从「通用」换到「红队（内网）」", notice)
	}
	if n := switchAuditCount(t, d, id); n != 1 {
		t.Fatalf("审计行数 = %d，want 1", n)
	}
}

// TestTakeProfileSwitchNoticeOnce 换档后第一次取非空且含「换到」，列已清空；第二次空串。
func TestTakeProfileSwitchNoticeOnce(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	if _, err := d.SwitchTaskProfile(id, "src", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}
	notice, err := d.TakeProfileSwitchNotice(id)
	if err != nil {
		t.Fatalf("首次取告知: %v", err)
	}
	if !containsAll(notice, "换到") {
		t.Fatalf("首次告知 = %q，应含「换到」", notice)
	}
	if raw := switchNoticeColumn(t, d, id); raw != "" {
		t.Fatalf("取走后列应清空，仍为 %q", raw)
	}
	again, err := d.TakeProfileSwitchNotice(id)
	if err != nil {
		t.Fatalf("二次取告知: %v", err)
	}
	if again != "" {
		t.Fatalf("二次取告知 = %q，want 空串", again)
	}
}

// TestSwitchTaskProfileKeepsLatestNotice 告知只保留最新一条（遗留 92）：连续两次换档都不取，
// 取到的是第二次的「src → redteam」，不含第一次的 general。
func TestSwitchTaskProfileKeepsLatestNotice(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	if _, err := d.SwitchTaskProfile(id, "src", "standard", "human"); err != nil {
		t.Fatalf("第一次换档: %v", err)
	}
	if _, err := d.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("第二次换档: %v", err)
	}
	notice, err := d.TakeProfileSwitchNotice(id)
	if err != nil {
		t.Fatalf("取告知: %v", err)
	}
	if !containsAll(notice, "SRC", "红队") {
		t.Fatalf("告知 = %q，应是从 SRC 到红队", notice)
	}
	if containsAll(notice, "通用") {
		t.Fatalf("告知 = %q，不该含第一次的通用档（只保留最新）", notice)
	}
}

// TestSwitchTaskProfileUnknownWritesNothing 未知档位一字不写（档位/口径/快照/mode 与审计）。
func TestSwitchTaskProfileUnknownWritesNothing(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	pBefore, sBefore, mBefore, snapBefore := switchProfileCols(t, d, id)

	_, err := d.SwitchTaskProfile(id, "yolo", "standard", "human")
	if !errors.Is(err, taskprofile.ErrUnknownProfile) {
		t.Fatalf("err = %v，want ErrUnknownProfile", err)
	}
	pAfter, sAfter, mAfter, snapAfter := switchProfileCols(t, d, id)
	if pAfter != pBefore || sAfter != sBefore || mAfter != mBefore || snapAfter != snapBefore {
		t.Fatalf("未知档位改动了库：\nbefore %q/%q/%q %s\nafter  %q/%q/%q %s",
			pBefore, sBefore, mBefore, snapBefore, pAfter, sAfter, mAfter, snapAfter)
	}
	if n := switchAuditCount(t, d, id); n != 0 {
		t.Fatalf("未知档位写了 %d 条审计", n)
	}
}

// TestSwitchTaskProfileSameTargetIsNoop 同档幂等：Changed=false，不写审计、不写告知、快照逐字节不变。
func TestSwitchTaskProfileSameTargetIsNoop(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	_, _, _, snapBefore := switchProfileCols(t, d, id)

	res, err := d.SwitchTaskProfile(id, "general", "standard", "human")
	if err != nil {
		t.Fatalf("同档换档: %v", err)
	}
	if res == nil || res.Changed {
		t.Fatalf("res = %+v，want Changed=false", res)
	}
	if n := switchAuditCount(t, d, id); n != 0 {
		t.Fatalf("同档换档写了 %d 条审计", n)
	}
	if notice := switchNoticeColumn(t, d, id); notice != "" {
		t.Fatalf("同档换档写了告知 %q", notice)
	}
	if _, _, _, snapAfter := switchProfileCols(t, d, id); snapAfter != snapBefore {
		t.Fatalf("同档换档改写了快照：%s → %s", snapBefore, snapAfter)
	}
}

// TestSwitchTaskProfileKeepsFrozenScope 换到 redteam 不把已冻结的 scope_frozen_at 改写成换档时刻
// （遗留 97：写死具体时刻并用 time.Time 相等断言）。
func TestSwitchTaskProfileKeepsFrozenScope(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	frozen := time.Date(2026, 11, 20, 10, 0, 0, 0, time.FixedZone("CST", 8*3600))
	if _, err := d.Exec(`UPDATE tasks SET scope_frozen_at=$2 WHERE id=$1`, id, frozen); err != nil {
		t.Fatalf("预置冻结时刻: %v", err)
	}
	if _, err := d.SwitchTaskProfile(id, "redteam", "standard", "human"); err != nil {
		t.Fatalf("换档: %v", err)
	}
	var got time.Time
	if err := d.QueryRow(`SELECT scope_frozen_at FROM tasks WHERE id=$1`, id).Scan(&got); err != nil {
		t.Fatalf("回读冻结时刻: %v", err)
	}
	if !got.Equal(frozen) {
		t.Fatalf("冻结时刻被改写：want %v got %v", frozen, got)
	}
}

// TestSwitchTaskProfileRefusesUnfrozenStartedTask 盖过 first_run_at（带超时的任务首跑时引擎会盖）
// 而从未冻结范围的任务换到需要初始范围的 redteam → ErrTaskProfileScopeUnfrozen，且一字不写。
// 不带超时的任务没有这个戳，那条路径见 TestSwitchTaskProfileStartedEvidence。
func TestSwitchTaskProfileRefusesUnfrozenStartedTask(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	if _, err := d.StampFirstRun(id, 0); err != nil {
		t.Fatalf("盖 first_run_at: %v", err)
	}
	assertSwitchRefusedUnchanged(t, d, id)
}

// TestSwitchTaskProfileAllowsNeverRunTask 从未运行（first_run_at 与 scope_frozen_at 均 NULL）→
// 换到 redteam 成功，冻结列仍留空（首次启动由任务 13 冻结）。
func TestSwitchTaskProfileAllowsNeverRunTask(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	res, err := d.SwitchTaskProfile(id, "redteam", "standard", "human")
	if err != nil {
		t.Fatalf("从未运行的任务换档应成功: %v", err)
	}
	if res == nil || !res.Changed {
		t.Fatalf("res = %+v，want Changed=true", res)
	}
	var frozen *time.Time
	if err := d.QueryRow(`SELECT scope_frozen_at FROM tasks WHERE id=$1`, id).Scan(&frozen); err != nil {
		t.Fatalf("回读冻结列: %v", err)
	}
	if frozen != nil {
		t.Fatalf("从未运行的任务换档后 scope_frozen_at 应为 NULL，got %v", frozen)
	}
}

// TestSwitchTaskProfileStartedEvidence 「运行过」不能只看 first_run_at：引擎只给带超时的任务盖这个戳
// （server/engine_timeout.go 的 stampFirstRun），不带超时的任务跑过也还是 NULL——生产库里跑过几万步
// 的任务就是这样，累计运行秒数也可能是 0。规划轮开始过、或 agent 有过输出（activity 里有 round /
// usage / thinking / tool_use / tool_result 行）就算运行过，换到 redteam 同样被拒且一字不写；系统
// 通知、用户输入、拦截审批这些不是运行留下的活动不算，没运行过的任务照常可换。
func TestSwitchTaskProfileStartedEvidence(t *testing.T) {
	ran := []Activity{
		{Worker: "planner", Kind: "round", Summary: "第 0 轮目标拆解"},
		{Worker: "planner", Kind: "usage", Summary: "tokens"},
		{Worker: "planner", Kind: "thinking", Summary: "先看目标"},
		{Worker: "work#1", Kind: "tool_use", Tool: "Bash", Summary: "curl example.com"},
		{Worker: "work#1", Kind: "tool_result", Tool: "Bash", Summary: "ok"},
	}
	for _, act := range ran {
		t.Run("ran_"+act.Kind, func(t *testing.T) {
			d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
			appendSwitchTaskActivity(t, d, id, act)
			assertSwitchRefusedUnchanged(t, d, id)
		})
	}
	notRan := []Activity{
		{Worker: "system", Kind: "text", Summary: "未启动：档位检查没有通过"},
		{Worker: "system", Kind: "text", IsError: true, Summary: "终局判定未启动：档位快照读不到"},
		{Kind: "user", Summary: "拿下后台"},
		{Kind: "intercept_request", Summary: "请求放行"},
	}
	for _, act := range notRan {
		t.Run("not_ran_"+act.Kind, func(t *testing.T) {
			d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
			appendSwitchTaskActivity(t, d, id, act)
			res, err := d.SwitchTaskProfile(id, "redteam", "standard", "human")
			if err != nil || res == nil || !res.Changed {
				t.Fatalf("没运行过的任务换到 redteam 应成功：res=%+v err=%v", res, err)
			}
		})
	}
}

// appendSwitchTaskActivity 给任务的分析图写一条活动（模拟引擎或系统留下的记录）。
func appendSwitchTaskActivity(t *testing.T, d *DB, id int64, a Activity) {
	t.Helper()
	task, err := d.GetTask(id)
	if err != nil {
		t.Fatalf("读任务: %v", err)
	}
	if _, err := d.Exploration(task.ExplorationID).AppendActivity(a); err != nil {
		t.Fatalf("写活动: %v", err)
	}
}

// assertSwitchRefusedUnchanged 换到 redteam 被冻结复核拒绝，且档位/口径/快照/审计一字不写。
func assertSwitchRefusedUnchanged(t *testing.T, d *DB, id int64) {
	t.Helper()
	pBefore, sBefore, _, snapBefore := switchProfileCols(t, d, id)

	_, err := d.SwitchTaskProfile(id, "redteam", "standard", "human")
	if !errors.Is(err, ErrTaskProfileScopeUnfrozen) {
		t.Fatalf("err = %v，want ErrTaskProfileScopeUnfrozen", err)
	}
	pAfter, sAfter, _, snapAfter := switchProfileCols(t, d, id)
	if pAfter != pBefore || sAfter != sBefore || snapAfter != snapBefore {
		t.Fatalf("被拒的换档改动了库：%q/%q → %q/%q", pBefore, sBefore, pAfter, sAfter)
	}
	if n := switchAuditCount(t, d, id); n != 0 {
		t.Fatalf("被拒的换档写了 %d 条审计", n)
	}
}

// TestSwitchTaskProfileRepairsBrokenSnapshot 坏快照（'{}'）可经换档修复；审计行的 from_profile
// 仍记原来的 general、from_version 留空（旧快照读不出）。
func TestSwitchTaskProfileRepairsBrokenSnapshot(t *testing.T) {
	d, id := openSwitchTask(t, TaskCreateOptions{Profile: "general", Stance: "standard"})
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
		t.Fatalf("破坏快照: %v", err)
	}
	res, err := d.SwitchTaskProfile(id, "src", "standard", "human")
	if err != nil {
		t.Fatalf("坏快照换档应成功: %v", err)
	}
	if res == nil || !res.Changed {
		t.Fatalf("res = %+v，want Changed=true", res)
	}
	profile, _, _, snap := switchProfileCols(t, d, id)
	if profile != "src" {
		t.Fatalf("profile = %q，want src", profile)
	}
	if _, err := UnmarshalProfileSnapshot([]byte(snap)); err != nil {
		t.Fatalf("换档后快照应可解: %v", err)
	}
	if res.FromProfile != "general" || res.FromVersion != "" {
		t.Fatalf("审计行 from = %q/%q，want general/（空）", res.FromProfile, res.FromVersion)
	}
}

// TestSwitchTaskProfileRepairsBrokenSnapshotSameTarget 同档但快照坏（空快照，或信封 key 与档位列
// 对不上）：再确认一次必须按当前档重建快照——Changed=true、Repaired=true，审计一行 from=to=当前档。
// 档位没变，所以不做冻结复核（运行过但从未冻结也照修）、不写换档告知。修好之后 GetTaskProfile
// 读得出，再确认一次回到幂等的 no-op。
func TestSwitchTaskProfileRepairsBrokenSnapshotSameTarget(t *testing.T) {
	breakages := []struct {
		name  string
		apply func(t *testing.T, d *DB, id int64)
	}{
		{name: "empty_snapshot", apply: func(t *testing.T, d *DB, id int64) {
			if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, id); err != nil {
				t.Fatalf("破坏快照: %v", err)
			}
		}},
		{name: "envelope_key_mismatch", apply: func(t *testing.T, d *DB, id int64) {
			def, err := taskprofile.Load("general")
			if err != nil {
				t.Fatalf("装载 general: %v", err)
			}
			raw, err := MarshalProfileSnapshot(def)
			if err != nil {
				t.Fatalf("生成 general 快照: %v", err)
			}
			if _, err := d.Exec(`UPDATE tasks SET profile_snapshot=$2::jsonb WHERE id=$1`, id, string(raw)); err != nil {
				t.Fatalf("写入 key 对不上的快照: %v", err)
			}
		}},
	}
	for _, b := range breakages {
		t.Run(b.name, func(t *testing.T) {
			d, id := openSwitchTask(t, TaskCreateOptions{Profile: "redteam", Stance: "standard"})
			// 运行过但从未冻结：真要换到 redteam 会被冻结复核拒绝；修复不受它约束。
			if _, err := d.StampFirstRun(id, 0); err != nil {
				t.Fatalf("盖 first_run_at: %v", err)
			}
			b.apply(t, d, id)

			res, err := d.SwitchTaskProfile(id, "redteam", "standard", "human")
			if err != nil {
				t.Fatalf("同档修复坏快照: %v", err)
			}
			if res == nil || !res.Changed || !res.Repaired {
				t.Fatalf("res = %+v，want Changed=true Repaired=true", res)
			}
			profile, stance, _, snap := switchProfileCols(t, d, id)
			if profile != "redteam" || stance != "standard" {
				t.Fatalf("修复改了档位或口径：%q/%q", profile, stance)
			}
			if _, err := UnmarshalProfileSnapshot([]byte(snap)); err != nil {
				t.Fatalf("修复后快照应可解: %v", err)
			}
			if n := switchAuditCount(t, d, id); n != 1 {
				t.Fatalf("修复应写 1 条审计，got %d", n)
			}
			var from, to string
			if err := d.QueryRow(`SELECT from_profile, to_profile FROM task_profile_switches WHERE task_id=$1`, id).
				Scan(&from, &to); err != nil {
				t.Fatalf("读取审计行: %v", err)
			}
			if from != "redteam" || to != "redteam" {
				t.Fatalf("审计行 = %q → %q，want redteam → redteam", from, to)
			}
			if notice := switchNoticeColumn(t, d, id); notice != "" {
				t.Fatalf("同档修复不应写换档告知，got %q", notice)
			}
			tp, err := d.GetTaskProfile(id)
			if err != nil || tp == nil || tp.Definition == nil {
				t.Fatalf("修复后应能读出档位：tp=%+v err=%v", tp, err)
			}

			res, err = d.SwitchTaskProfile(id, "redteam", "standard", "human")
			if err != nil || res.Changed {
				t.Fatalf("修好之后再确认应是 no-op：res=%+v err=%v", res, err)
			}
			if n := switchAuditCount(t, d, id); n != 1 {
				t.Fatalf("修好之后的 no-op 不应再写审计，got %d 条", n)
			}
		})
	}
}

// containsAll 报告 s 是否同时包含全部子串。
func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
