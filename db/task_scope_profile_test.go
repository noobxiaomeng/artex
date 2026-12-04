package db

import (
	"errors"
	"testing"
)

// openScopeProfileTestDB 打开隔离测试库。范围/冻结类用例各自自建自清，能在同一个
// artex_test 库反复跑。
func openScopeProfileTestDB(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("open postgres: %v", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// newScopeProfileTask 建一个挂了给定档位、尚未冻结范围的任务，并登记级联删除。
func newScopeProfileTask(t *testing.T, d *DB, profile string) *Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("范围冻结用例", "验证初始范围冻结与写入路径", TaskCreateOptions{Profile: profile})
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	return task
}

// frozenAt 读任务当前的 scope_frozen_at（nil=未冻结）。
func frozenAt(t *testing.T, d *DB, taskID int64) bool {
	t.Helper()
	tp, err := d.GetTaskProfile(taskID)
	if err != nil {
		t.Fatalf("读任务档位: %v", err)
	}
	return tp.ScopeFrozenAt != nil
}

// TestTaskScopeFreezeIdempotent 首次冻结返回 true 并写入时间；再次冻结返回 false 且时间戳不变。
func TestTaskScopeFreezeIdempotent(t *testing.T) {
	d := openScopeProfileTestDB(t)
	task := newScopeProfileTask(t, d, "general")

	first, err := d.FreezeTaskScope(task.ID)
	if err != nil {
		t.Fatalf("首次冻结: %v", err)
	}
	if !first {
		t.Fatal("首次冻结应返回 true")
	}
	tp1, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("读任务档位: %v", err)
	}
	if tp1.ScopeFrozenAt == nil {
		t.Fatal("首次冻结后 scope_frozen_at 仍为 NULL")
	}
	frozen1 := *tp1.ScopeFrozenAt

	second, err := d.FreezeTaskScope(task.ID)
	if err != nil {
		t.Fatalf("再次冻结: %v", err)
	}
	if second {
		t.Fatal("已冻结的任务再次冻结应返回 false（幂等闸）")
	}
	tp2, err := d.GetTaskProfile(task.ID)
	if err != nil {
		t.Fatalf("读任务档位: %v", err)
	}
	if tp2.ScopeFrozenAt == nil || !tp2.ScopeFrozenAt.Equal(frozen1) {
		t.Fatalf("再次冻结改动了时间戳: %v -> %v", frozen1, tp2.ScopeFrozenAt)
	}
}

// TestListFrozenScopeExcludesLaterRows 冻结后插入的范围行不进冻结集；冻结前插入的进。
func TestListFrozenScopeExcludesLaterRows(t *testing.T) {
	d := openScopeProfileTestDB(t)
	task := newScopeProfileTask(t, d, "general")
	as := d.Assets()

	if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "before-freeze.test", Source: "agent"}); err != nil {
		t.Fatalf("冻结前写行: %v", err)
	}
	if _, err := d.FreezeTaskScope(task.ID); err != nil {
		t.Fatalf("冻结: %v", err)
	}
	if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "after-freeze.test", Source: "agent"}); err != nil {
		t.Fatalf("冻结后写行: %v", err)
	}

	rows, err := d.ListFrozenScope(task.ID)
	if err != nil {
		t.Fatalf("ListFrozenScope: %v", err)
	}
	var sawBefore, sawAfter bool
	for _, r := range rows {
		if r.Domain == "before-freeze.test" {
			sawBefore = true
		}
		if r.Domain == "after-freeze.test" {
			sawAfter = true
		}
	}
	if !sawBefore {
		t.Fatalf("冻结集丢了冻结前插入的行: %+v", rows)
	}
	if sawAfter {
		t.Fatalf("冻结集混入了冻结后插入的行: %+v", rows)
	}
}

// TestListFrozenScopeNeverFrozenIsEmpty 未冻结任务返回空切片（不是全部行）。
func TestListFrozenScopeNeverFrozenIsEmpty(t *testing.T) {
	d := openScopeProfileTestDB(t)
	task := newScopeProfileTask(t, d, "general")
	as := d.Assets()
	if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "never-frozen.test", Source: "agent"}); err != nil {
		t.Fatalf("写行: %v", err)
	}

	rows, err := d.ListFrozenScope(task.ID)
	if err != nil {
		t.Fatalf("ListFrozenScope: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("未冻结任务的冻结集应为空，got %d 行: %+v", len(rows), rows)
	}
}

// TestListEffectiveInitialScopeIncludesManual 冻结后插入的 source='manual' 行必须进
// ListEffectiveInitialScope、但不进 ListFrozenScope（这是「空范围被拦后能否解封」的通路）。
func TestListEffectiveInitialScopeIncludesManual(t *testing.T) {
	d := openScopeProfileTestDB(t)
	task := newScopeProfileTask(t, d, "redteam")
	as := d.Assets()
	if _, err := d.FreezeTaskScope(task.ID); err != nil {
		t.Fatalf("冻结: %v", err)
	}
	if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "manual-after-freeze.test", Source: "manual"}); err != nil {
		t.Fatalf("写 manual 行: %v", err)
	}

	eff, err := d.ListEffectiveInitialScope(task.ID)
	if err != nil {
		t.Fatalf("ListEffectiveInitialScope: %v", err)
	}
	var sawManual bool
	for _, r := range eff {
		if r.Domain == "manual-after-freeze.test" {
			sawManual = true
		}
	}
	if !sawManual {
		t.Fatalf("ListEffectiveInitialScope 漏掉了冻结后的 manual 行: %+v", eff)
	}

	frozen, err := d.ListFrozenScope(task.ID)
	if err != nil {
		t.Fatalf("ListFrozenScope: %v", err)
	}
	for _, r := range frozen {
		if r.Domain == "manual-after-freeze.test" {
			t.Fatalf("冻结集不该含冻结后的 manual 行: %+v", frozen)
		}
	}
}

// TestScopeContains 纯函数：root_domain 覆盖下级子域、/24 覆盖段内 IP、段外/根域外为 false、
// 空初始集恒 false。
func TestScopeContains(t *testing.T) {
	cases := []struct {
		name      string
		initial   []TaskScope
		candidate TaskScope
		want      bool
	}{
		{
			name:      "root_domain 覆盖下级子域",
			initial:   []TaskScope{{Kind: "root_domain", Domain: "example.com"}},
			candidate: TaskScope{Kind: "subdomain", Domain: "api.example.com"},
			want:      true,
		},
		{
			name:      "root_domain 不覆盖另一个根域",
			initial:   []TaskScope{{Kind: "root_domain", Domain: "example.com"}},
			candidate: TaskScope{Kind: "root_domain", Domain: "other.test"},
			want:      false,
		},
		{
			name:      "/24 覆盖段内 IP",
			initial:   []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}},
			candidate: TaskScope{Kind: "ip", Net: "10.0.0.55/32"},
			want:      true,
		},
		{
			name:      "/24 不覆盖段外 IP",
			initial:   []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}},
			candidate: TaskScope{Kind: "ip", Net: "10.0.1.5/32"},
			want:      false,
		},
		{
			name:      "空初始集恒 false",
			initial:   []TaskScope{},
			candidate: TaskScope{Kind: "root_domain", Domain: "example.com"},
			want:      false,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ScopeContains(c.initial, c.candidate); got != c.want {
				t.Fatalf("ScopeContains = %v, want %v", got, c.want)
			}
		})
	}
}

// TestScopeContainsRejectsWiderCandidate 安全复核问题 1：候选比冻结行**更宽**时必须判
// false（走 pending / 逐档分流），否则一次调用同时绕过写入侧待授权与执行侧范围闸门。
//
// 判据与任务 12 的 CheckNetwork 一致：网段要求「行前缀 ≤ 候选前缀且首末地址都落在行内」，
// 只拿候选首地址喂 net.Contains 会把 /8 判成被 /24 覆盖。
func TestScopeContainsRejectsWiderCandidate(t *testing.T) {
	cases := []struct {
		name      string
		initial   []TaskScope
		candidate TaskScope
		want      bool
	}{
		{
			name:      "冻结 /24 不覆盖更宽的 /8",
			initial:   []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}},
			candidate: TaskScope{Kind: "cidr", Net: "10.0.0.0/8"},
			want:      false,
		},
		{
			name:      "冻结 /24 不覆盖更宽的 /16",
			initial:   []TaskScope{{Kind: "cidr", Net: "10.0.0.0/24"}},
			candidate: TaskScope{Kind: "cidr", Net: "10.0.0.0/16"},
			want:      false,
		},
		{
			name:      "冻结单主机 /32 不覆盖以同一首地址起的 /8",
			initial:   []TaskScope{{Kind: "ip", Net: "10.0.0.5/32"}},
			candidate: TaskScope{Kind: "cidr", Net: "10.0.0.5/8"},
			want:      false,
		},
		{
			name:      "冻结 subdomain 不覆盖同名的 root_domain 候选",
			initial:   []TaskScope{{Kind: "subdomain", Domain: "api.example.com"}},
			candidate: TaskScope{Kind: "root_domain", Domain: "api.example.com"},
			want:      false,
		},
		{
			name:      "冻结 /8 覆盖更窄的 /24",
			initial:   []TaskScope{{Kind: "cidr", Net: "10.0.0.0/8"}},
			candidate: TaskScope{Kind: "cidr", Net: "10.0.0.0/24"},
			want:      true,
		},
		{
			name:      "冻结 root_domain 覆盖同名的 root_domain 候选",
			initial:   []TaskScope{{Kind: "root_domain", Domain: "example.com"}},
			candidate: TaskScope{Kind: "root_domain", Domain: "example.com"},
			want:      true,
		},
		{
			name:      "冻结单主机不覆盖相邻单主机",
			initial:   []TaskScope{{Kind: "ip", Net: "10.0.0.5/32"}},
			candidate: TaskScope{Kind: "ip", Net: "10.0.0.6/32"},
			want:      false,
		},
		{
			name:      "冻结单主机覆盖同一条单主机",
			initial:   []TaskScope{{Kind: "ip", Net: "10.0.0.5/32"}},
			candidate: TaskScope{Kind: "ip", Net: "10.0.0.5/32"},
			want:      true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ScopeContains(c.initial, c.candidate); got != c.want {
				t.Fatalf("ScopeContains = %v, want %v", got, c.want)
			}
		})
	}
}

// TestAddTaskScopeWithActionRejectsWiderCandidate 安全复核问题 1 的落库侧：冻结 /24 后
// 上报更宽的 /8（或冻结 subdomain 后上报同名 root_domain）不得落成 in_scope 活行。
func TestAddTaskScopeWithActionRejectsWiderCandidate(t *testing.T) {
	d := openScopeProfileTestDB(t)
	as := d.Assets()

	t.Run("redteam 冻结 /24 后上报 /8 落 pending", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.0/24", Source: "agent"}); err != nil {
			t.Fatalf("写初始范围: %v", err)
		}
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.0/8", Source: "auto"})
		if err != nil {
			t.Fatalf("写入更宽网段: %v", err)
		}
		if status != "pending" {
			t.Fatalf("更宽网段状态 = %q, want pending（不许判成 in_scope）", status)
		}
		rows, err := as.ListTaskScope(task.ID)
		if err != nil {
			t.Fatalf("列范围行: %v", err)
		}
		found := false
		for _, r := range rows {
			if r.Net == "10.0.0.0/8" {
				found = true
				if r.Source != "pending" {
					t.Fatalf("更宽网段落库 source = %q, want pending: %+v", r.Source, r)
				}
			}
		}
		if !found {
			t.Fatalf("/8 行未落库: %+v", rows)
		}
	})

	t.Run("general 冻结 /24 后上报 /8 落 expanded 且 source=auto", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.0/24", Source: "agent"}); err != nil {
			t.Fatalf("写初始范围: %v", err)
		}
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.0/8", Source: "auto"})
		if err != nil {
			t.Fatalf("写入更宽网段: %v", err)
		}
		if status != "expanded" {
			t.Fatalf("general 更宽网段状态 = %q, want expanded", status)
		}
	})

	t.Run("redteam 冻结 subdomain 后上报同名 root_domain 落 pending", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: "api.example.com", Source: "agent"}); err != nil {
			t.Fatalf("写初始范围: %v", err)
		}
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "api.example.com", Source: "auto"})
		if err != nil {
			t.Fatalf("写入同名根域: %v", err)
		}
		if status != "pending" {
			t.Fatalf("同名根域状态 = %q, want pending", status)
		}
	})
}

// TestAddTaskScopeWithActionProfileReadFailureDenies 安全复核问题 2：读档位失败不许当成
// 「没有档位」。redteam（load_failure_action=deny）必须报错、不写；general（allow）按读取
// 失败放行并记录（原样写）。
func TestAddTaskScopeWithActionProfileReadFailureDenies(t *testing.T) {
	d := openScopeProfileTestDB(t)
	as := d.Assets()

	breakSnapshot := func(t *testing.T, taskID int64) {
		t.Helper()
		if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, taskID); err != nil {
			t.Fatalf("破坏快照: %v", err)
		}
	}

	t.Run("redteam 读档位失败报错且不落行", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "cidr", Net: "10.0.0.0/24", Source: "agent"}); err != nil {
			t.Fatalf("写初始范围: %v", err)
		}
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		breakSnapshot(t, task.ID)

		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "ip", Net: "203.0.113.9/32", Source: "agent"}); err == nil {
			t.Fatal("redteam 读档位失败时仍写入范围行（load_failure_action=deny 必须不放行）")
		}
		rows, err := as.ListTaskScope(task.ID)
		if err != nil {
			t.Fatalf("列范围行: %v", err)
		}
		for _, r := range rows {
			if r.Net == "203.0.113.9/32" {
				t.Fatalf("redteam 读档位失败仍落了范围行: %+v", r)
			}
		}
	})

	t.Run("general 读档位失败按 allow 原样写入", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		breakSnapshot(t, task.ID)

		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "failopen.test", Source: "agent"})
		if err != nil {
			t.Fatalf("general 读档位失败应放行并记录，got %v", err)
		}
		if status != "in_scope" {
			t.Fatalf("general 读档位失败状态 = %q, want in_scope", status)
		}
		rows, err := as.ListTaskScope(task.ID)
		if err != nil {
			t.Fatalf("列范围行: %v", err)
		}
		found := false
		for _, r := range rows {
			if r.Domain == "failopen.test" && r.Source == "agent" {
				found = true
			}
		}
		if !found {
			t.Fatalf("general 读档位失败未按原 source 落库: %+v", rows)
		}
	})
}

// TestAddTaskScopeWithActionStates 钉住三条写入路径唯一落库入口的状态矩阵。
func TestAddTaskScopeWithActionStates(t *testing.T) {
	d := openScopeProfileTestDB(t)
	as := d.Assets()

	t.Run("未冻结按原 source 写入且 in_scope", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "notfrozen.test", Source: "agent"})
		if err != nil {
			t.Fatalf("写入: %v", err)
		}
		if status != "in_scope" {
			t.Fatalf("未冻结状态 = %q, want in_scope", status)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 || rows[0].Source != "agent" {
			t.Fatalf("未冻结写入的 source 应原样为 agent: %+v", rows)
		}
	})

	t.Run("已冻结且在范围内 in_scope", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "within.test", Source: "auto"}); err != nil {
			t.Fatalf("写初始行: %v", err)
		}
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "subdomain", Domain: "api.within.test", Source: "auto"})
		if err != nil {
			t.Fatalf("写入范围内子域: %v", err)
		}
		if status != "in_scope" {
			t.Fatalf("范围内状态 = %q, want in_scope", status)
		}
	})

	t.Run("已冻结且范围外 general 落 expanded", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "outside-general.test", Source: "auto"})
		if err != nil {
			t.Fatalf("写入范围外行: %v", err)
		}
		if status != "expanded" {
			t.Fatalf("general 范围外状态 = %q, want expanded", status)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 || rows[0].Source != "auto" {
			t.Fatalf("general 范围外落库 source 应为 auto: %+v", rows)
		}
	})

	t.Run("已冻结且范围外 redteam 落 pending", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "outside-rt.test", Source: "auto"})
		if err != nil {
			t.Fatalf("写入范围外行: %v", err)
		}
		if status != "pending" {
			t.Fatalf("redteam 范围外状态 = %q, want pending", status)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 || rows[0].Source != "pending" {
			t.Fatalf("redteam 范围外落库 source 应为 pending: %+v", rows)
		}
	})

	t.Run("已冻结且范围外 manual 落 expanded 且 source=manual", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "outside-manual.test", Source: "manual"})
		if err != nil {
			t.Fatalf("写入 manual 行: %v", err)
		}
		if status != "expanded" {
			t.Fatalf("manual 范围外状态 = %q, want expanded", status)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 || rows[0].Source != "manual" {
			t.Fatalf("manual 范围外落库 source 应为 manual: %+v", rows)
		}
	})

	t.Run("def 为 nil 按原 source 写入且 in_scope", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := d.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
			t.Fatalf("降级为老任务: %v", err)
		}
		status, err := as.AddTaskScopeWithAction(task.ID, TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "oldtimer.test", Source: "auto"})
		if err != nil {
			t.Fatalf("写入老任务范围: %v", err)
		}
		if status != "in_scope" {
			t.Fatalf("老任务状态 = %q, want in_scope", status)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 || rows[0].Source != "auto" {
			t.Fatalf("老任务范围写入应照原 source 落库: %+v", rows)
		}
	})

	t.Run("同一条重复写返回同一 status 且不报错", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		ts := TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "dup.test", Source: "agent"}
		s1, err := as.AddTaskScopeWithAction(task.ID, ts)
		if err != nil {
			t.Fatalf("首次写: %v", err)
		}
		s2, err := as.AddTaskScopeWithAction(task.ID, ts)
		if err != nil {
			t.Fatalf("重复写: %v", err)
		}
		if s1 != s2 {
			t.Fatalf("重复写返回不同 status: %q vs %q", s1, s2)
		}
		rows, _ := d.Assets().ListTaskScope(task.ID)
		if len(rows) != 1 {
			t.Fatalf("重复写产生了多行: %+v", rows)
		}
	})
}

// TestTaskProfileDefinitionFromSnapshot 校验跨包档位定义读取入口：快照有内容 → Key/Scope
// 与快照一致；快照 '{}' → ErrTaskProfileSnapshotMissing；profile 列为空 → nil,nil。
func TestTaskProfileDefinitionFromSnapshot(t *testing.T) {
	d := openScopeProfileTestDB(t)
	as := d.Assets()

	t.Run("快照有内容", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		def, err := as.TaskProfileDefinition(task.ID)
		if err != nil {
			t.Fatalf("TaskProfileDefinition: %v", err)
		}
		if def == nil || def.Key != "redteam" {
			t.Fatalf("档位定义 = %+v, want key redteam", def)
		}
		if !def.Scope.RequireInitialScope {
			t.Fatal("redteam 档应要求初始范围")
		}
	})

	t.Run("快照为空返回 ErrTaskProfileSnapshotMissing", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "redteam")
		if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
			t.Fatalf("清空快照: %v", err)
		}
		if _, err := as.TaskProfileDefinition(task.ID); !errors.Is(err, ErrTaskProfileSnapshotMissing) {
			t.Fatalf("空快照 err = %v, want ErrTaskProfileSnapshotMissing", err)
		}
	})

	t.Run("profile 为空返回 nil,nil", func(t *testing.T) {
		task := newScopeProfileTask(t, d, "general")
		if _, err := d.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
			t.Fatalf("降级为老任务: %v", err)
		}
		def, err := as.TaskProfileDefinition(task.ID)
		if err != nil {
			t.Fatalf("老任务不该报错: %v", err)
		}
		if def != nil {
			t.Fatalf("老任务应返回 nil 定义，got %+v", def)
		}
	})
}

// TestTaskScopeSourceCheckAdmitsPending 行为断言：task_scope.source 的 CHECK 已扩到含
// 'pending'（约束名不连库核对，只认行为，替代按名假定）。
func TestTaskScopeSourceCheckAdmitsPending(t *testing.T) {
	d := openScopeProfileTestDB(t)
	task := newScopeProfileTask(t, d, "general")
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source) VALUES($1,'root_domain','pending-check.test','pending')`, task.ID); err != nil {
		t.Fatalf("插入 source='pending' 行失败（CHECK 未含 pending）: %v", err)
	}
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1 AND source='pending'`, task.ID).Scan(&n); err != nil {
		t.Fatalf("读取 pending 行: %v", err)
	}
	if n != 1 {
		t.Fatalf("source='pending' 行数 = %d, want 1", n)
	}
}
