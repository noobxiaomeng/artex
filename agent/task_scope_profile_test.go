package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

// newAgentScopeTask 建一个挂给定档位的真实任务（task_scope.task_id 有外键，必须建真任务），
// 可选预置一条初始 root_domain 并冻结范围，供「范围内/范围外」判定。
func newAgentScopeTask(t *testing.T, d *db.DB, profile string, freeze bool, initialRoot string) *db.Task {
	t.Helper()
	task, err := d.CreateTaskWithOptions("范围写入用例", "验证插入路径的范围判定", db.TaskCreateOptions{Profile: profile})
	if err != nil {
		t.Fatalf("创建任务: %v", err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	if initialRoot != "" {
		if _, err := d.Assets().AddTaskScopeWithAction(task.ID, db.TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: initialRoot, Source: "agent"}); err != nil {
			t.Fatalf("预置初始范围: %v", err)
		}
	}
	if freeze {
		if _, err := d.FreezeTaskScope(task.ID); err != nil {
			t.Fatalf("冻结范围: %v", err)
		}
	}
	return task
}

// scopeSourcesByDomain 把任务的范围行归成 domain→source，便于断言。
func scopeSourcesByDomain(t *testing.T, d *db.DB, taskID int64) map[string]string {
	t.Helper()
	rows, err := d.Assets().ListTaskScope(taskID)
	if err != nil {
		t.Fatalf("列范围行: %v", err)
	}
	out := map[string]string{}
	for _, r := range rows {
		if r.Domain != "" {
			out[r.Domain] = r.Source
		}
	}
	return out
}

// TestScopeGateWithoutRuntimeStillWrites ctx 未挂 Runtime（老任务/无档位）时 newScopeGate
// 必须返回非 nil gate 且照常落库——改前老任务的范围写入是无条件的，不许因 gate 返回 nil 而退化。
func TestScopeGateWithoutRuntimeStillWrites(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := newAgentScopeTask(t, d, "general", false, "")
	if _, err := d.Exec(`UPDATE tasks SET profile='', profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("降级为老任务: %v", err)
	}

	gate, err := newScopeGate(context.Background(), d.Assets(), task.ID)
	if err != nil {
		t.Fatalf("newScopeGate: %v", err)
	}
	if gate == nil {
		t.Fatal("ctx 无 Runtime 时 newScopeGate 返回了 nil gate，会抹掉老任务的范围累积")
	}
	status, err := gate.record(db.TaskScope{TaskID: task.ID, Kind: "root_domain", Domain: "gateless.test", Source: "auto"})
	if err != nil {
		t.Fatalf("record: %v", err)
	}
	if status != "in_scope" {
		t.Fatalf("老任务写入状态 = %q, want in_scope", status)
	}
	if got := scopeSourcesByDomain(t, d, task.ID)["gateless.test"]; got != "auto" {
		t.Fatalf("老任务落库 source = %q, want auto（改前无条件写，不许退化）", got)
	}
}

// TestScopeIntentAssets 派生逻辑与旧 AddAutoScope 逐项一致：root_domain / subdomain /
// service(URL 主机，去 :port) / ip 字面量回退 /32 / 服务 IP 字面量主机回退 /32。
func TestScopeIntentAssets(t *testing.T) {
	cases := []struct {
		name  string
		asset *db.Asset
		want  db.TaskScope
	}{
		{
			name:  "root_domain",
			asset: &db.Asset{Type: "root_domain", Domain: "example.com"},
			want:  db.TaskScope{Kind: "root_domain", Domain: "example.com"},
		},
		{
			name:  "subdomain",
			asset: &db.Asset{Type: "subdomain", Domain: "api.example.com"},
			want:  db.TaskScope{Kind: "subdomain", Domain: "api.example.com"},
		},
		{
			name:  "service URL 主机去端口",
			asset: &db.Asset{Type: "service", URL: "https://svc.example.com:8443/x"},
			want:  db.TaskScope{Kind: "subdomain", Domain: "svc.example.com"},
		},
		{
			name:  "ip 资产字面量回退 /32",
			asset: &db.Asset{Type: "ip", IP: "10.1.2.3"},
			want:  db.TaskScope{Kind: "ip", Net: "10.1.2.3/32"},
		},
		{
			name:  "service 主机为 IP 字面量回退 /32",
			asset: &db.Asset{Type: "service", Domain: "5.6.7.8", IP: "5.6.7.8"},
			want:  db.TaskScope{Kind: "ip", Net: "5.6.7.8/32"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := scopeIntentAssets(nil, 0, []*db.Asset{c.asset})
			if len(got) != 1 {
				t.Fatalf("候选数 = %d, want 1: %+v", len(got), got)
			}
			if got[0].Kind != c.want.Kind || got[0].Domain != c.want.Domain || got[0].Net != c.want.Net {
				t.Fatalf("派生 = %+v, want %+v", got[0], c.want)
			}
			if got[0].Source != "" {
				t.Fatalf("派生候选的 Source 应留空由调用方填，got %q", got[0].Source)
			}
		})
	}
}

// TestInsertAssetsAutoScopeExpansion insert_assets 自动派生：范围内子域 → source='auto'；
// 范围外新根域 general → 'auto'(expanded)、redteam → 'pending'。
func TestInsertAssetsAutoScopeExpansion(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	t.Run("范围内子域 auto", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "general", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callInsertAssets(t, ts, map[string]any{"assets": []any{
			map[string]any{"type": "subdomain", "domain": "api.in-scope.test"},
		}})
		if got := scopeSourcesByDomain(t, d, task.ID)["api.in-scope.test"]; got != "auto" {
			t.Fatalf("范围内子域 source = %q, want auto", got)
		}
	})

	t.Run("范围外新根域 general auto", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "general", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callInsertAssets(t, ts, map[string]any{"assets": []any{
			map[string]any{"type": "root_domain", "domain": "outside-general-ia.test"},
		}})
		if got := scopeSourcesByDomain(t, d, task.ID)["outside-general-ia.test"]; got != "auto" {
			t.Fatalf("general 范围外根域 source = %q, want auto", got)
		}
	})

	t.Run("范围外新根域 redteam pending", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "redteam", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callInsertAssets(t, ts, map[string]any{"assets": []any{
			map[string]any{"type": "root_domain", "domain": "outside-redteam-ia.test"},
		}})
		if got := scopeSourcesByDomain(t, d, task.ID)["outside-redteam-ia.test"]; got != "pending" {
			t.Fatalf("redteam 范围外根域 source = %q, want pending", got)
		}
	})
}

// callAddTaskScope 调 add_task_scope 工具，返回解析后的结果 map。
func callAddTaskScope(t *testing.T, ts *ToolSet, payload any) map[string]any {
	t.Helper()
	raw, _ := json.Marshal(payload)
	tool := ts.addTaskScope()
	res, err := tool.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatalf("add_task_scope Call error: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("unmarshal add_task_scope result: %v", err)
	}
	return out
}

// TestAddTaskScopeExpansionPolicy add_task_scope：范围内 → 'agent'；范围外 general → 'agent'；
// 范围外 redteam → 'pending'。
func TestAddTaskScopeExpansionPolicy(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	t.Run("范围内 agent", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "general", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callAddTaskScope(t, ts, map[string]any{"kind": "subdomain", "value": "api.in-scope.test", "reason": "范围内"})
		if got := scopeSourcesByDomain(t, d, task.ID)["api.in-scope.test"]; got != "agent" {
			t.Fatalf("范围内 add_task_scope source = %q, want agent", got)
		}
	})

	t.Run("范围外 general agent", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "general", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callAddTaskScope(t, ts, map[string]any{"kind": "root_domain", "value": "outside-general-add.test", "reason": "扩充"})
		if got := scopeSourcesByDomain(t, d, task.ID)["outside-general-add.test"]; got != "agent" {
			t.Fatalf("general 范围外 add_task_scope source = %q, want agent", got)
		}
	})

	t.Run("范围外 redteam pending", func(t *testing.T) {
		task := newAgentScopeTask(t, d, "redteam", true, "in-scope.test")
		ts := NewToolSet(nil, "")
		ts.SetTaskID(task.ID)
		ts.SetAssetStore(d.Assets(), d.Companies())
		callAddTaskScope(t, ts, map[string]any{"kind": "root_domain", "value": "outside-redteam-add.test", "reason": "扩充"})
		if got := scopeSourcesByDomain(t, d, task.ID)["outside-redteam-add.test"]; got != "pending" {
			t.Fatalf("redteam 范围外 add_task_scope source = %q, want pending", got)
		}
	})
}

// TestWorkerIntentAssetAutoScopeExpansion 复现 worker.execute 的意图锚定资产写入：意图点名
// root_domain 资产 → recordIntentScope 派生候选并落库；redteam 冻结后范围外资产落 pending。
// recordIntentScope 就是 worker.execute 里调的那段（改前内联在 worker.go，只能按同一组合间接验证）。
func TestWorkerIntentAssetAutoScopeExpansion(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := newAgentScopeTask(t, d, "redteam", true, "in-scope.test")

	assets := []*db.Asset{{Type: "root_domain", Domain: "worker-outside.test"}}
	if err := recordIntentScope(context.Background(), d.Assets(), task.ID, assets); err != nil {
		t.Fatalf("记录意图资产范围: %v", err)
	}
	if got := scopeSourcesByDomain(t, d, task.ID)["worker-outside.test"]; got != "pending" {
		t.Fatalf("redteam 范围外意图资产 source = %q, want pending", got)
	}
}

// TestRecordIntentScopeReportsWriteFailure worker 把意图点名的资产纳入范围时，写入失败必须报出来：
// SRC / 红队档读档位失败时 db 侧拒绝写入，吞掉错误等于范围边界静默缺失。
func TestRecordIntentScopeReportsWriteFailure(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := newAgentScopeTask(t, d, "src", true, "")
	// 坏快照：AddTaskScopeWithAction 读档位失败，src 档不放行、不写该行。
	if _, err := d.Exec(`UPDATE tasks SET profile_snapshot='{}'::jsonb WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("写坏快照: %v", err)
	}

	assets := []*db.Asset{{Type: "ip", IP: "203.0.113.10"}, {Type: "root_domain", Domain: "outside.test"}}
	err := recordIntentScope(context.Background(), d.Assets(), task.ID, assets)
	if err == nil {
		t.Fatal("写入被 db 拒绝时应返回错误，不能吞掉")
	}
	for _, want := range []string{"203.0.113.10", "outside.test"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("错误里应点名失败的候选 %q：%v", want, err)
		}
	}
	rows, err := d.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("列范围行: %v", err)
	}
	if len(rows) != 0 {
		t.Fatalf("被拒的候选不应落库，got %d 行", len(rows))
	}
}

// TestGoalsPhaseScopeNotGatedAsExpansion 未冻结任务（goals 阶段初始登记）经 add_task_scope
// 全部落 source='agent'——初始登记不被当成范围扩充。
func TestGoalsPhaseScopeNotGatedAsExpansion(t *testing.T) {
	d := testDB(t)
	defer d.Close()
	task := newAgentScopeTask(t, d, "redteam", false, "")

	ts := NewToolSet(nil, "")
	ts.SetTaskID(task.ID)
	ts.SetAssetStore(d.Assets(), d.Companies())
	callAddTaskScope(t, ts, map[string]any{"kind": "root_domain", "value": "goals-phase.test", "reason": "初始登记"})

	rows, err := d.Assets().ListTaskScope(task.ID)
	if err != nil {
		t.Fatalf("列范围行: %v", err)
	}
	if len(rows) != 1 {
		t.Fatalf("初始登记行数 = %d, want 1: %+v", len(rows), rows)
	}
	if rows[0].Source != "agent" {
		t.Fatalf("goals 阶段初始登记 source = %q, want agent（不该被判成 pending）", rows[0].Source)
	}
}
