package db

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// 这一组用例盯的是「死守卫」：json.Marshal(nil []string) 返回 "null"（4 字节），旧代码的
// len(agents)==0 守卫永不成立，模型省略可选参数 agents 时 tools.agents 被写成 JSONB 标量
// 'null'，于是 AgentBindingCounts 的 jsonb_array_elements_text(agents) 报错、所有 agent
// 的「工具 N」显示 0。三条写入路径各钉一条用例，便于变异逐条核对。

func newToolAgentsTestDB(t *testing.T) (*DB, string) {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = d.Close() }) // 先登记 → 最后执行
	key := fmt.Sprintf("b20_agents_nil_%d", time.Now().UnixNano())
	t.Cleanup(func() { _ = d.DeleteCustomTool(key) })
	return d, key
}

func assertAgentsIsArray(t *testing.T, d *DB, key, what string) {
	t.Helper()
	var kind string
	if err := d.QueryRow(`SELECT jsonb_typeof(agents) FROM tools WHERE key=$1`, key).Scan(&kind); err != nil {
		t.Fatal(err)
	}
	if kind != "array" {
		t.Fatalf("%s stored agents as jsonb %q, want array", what, kind)
	}
}

// TestToolAgentsNilCreateBecomesEmptyArray: CreateCustomTool with a nil Agents slice.
func TestToolAgentsNilCreateBecomesEmptyArray(t *testing.T) {
	d, key := newToolAgentsTestDB(t)
	if err := d.CreateCustomTool(&Tool{
		Key: key, Description: "nil agents", Enabled: true, Kind: "command",
		Exec: json.RawMessage(`{"command":"true"}`),
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	assertAgentsIsArray(t, d, key, "CreateCustomTool")
	if _, _, _, err := d.AgentBindingCounts(); err != nil {
		t.Fatalf("AgentBindingCounts must tolerate the row: %v", err)
	}
}

// TestToolAgentsNilUpdateCustomBecomesEmptyArray: UpdateCustomTool with a nil Agents slice.
func TestToolAgentsNilUpdateCustomBecomesEmptyArray(t *testing.T) {
	d, key := newToolAgentsTestDB(t)
	if err := d.CreateCustomTool(&Tool{
		Key: key, Description: "seeded", Enabled: true, Kind: "command",
		Exec: json.RawMessage(`{"command":"true"}`), Agents: []string{"worker"},
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := d.UpdateCustomTool(&Tool{
		Key: key, Description: "nil agents v2", Enabled: true, Kind: "command",
		Exec: json.RawMessage(`{"command":"true"}`),
	}); err != nil {
		t.Fatalf("update: %v", err)
	}
	assertAgentsIsArray(t, d, key, "UpdateCustomTool")
}

// TestUpdateToolAgentsNullBecomesEmptyArray: UpdateTool receives the literal "null" a
// caller gets from json.Marshal(nil []string) (that is what server_mgmt.go sends).
func TestUpdateToolAgentsNullBecomesEmptyArray(t *testing.T) {
	d, key := newToolAgentsTestDB(t)
	if err := d.CreateCustomTool(&Tool{
		Key: key, Description: "seeded", Enabled: true, Kind: "command",
		Exec: json.RawMessage(`{"command":"true"}`), Agents: []string{"worker"},
	}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := d.UpdateTool(key, "desc", json.RawMessage(`{}`), json.RawMessage(`null`), true); err != nil {
		t.Fatalf("UpdateTool: %v", err)
	}
	assertAgentsIsArray(t, d, key, "UpdateTool")
	if _, _, _, err := d.AgentBindingCounts(); err != nil {
		t.Fatalf("AgentBindingCounts must tolerate the row: %v", err)
	}
}

// TestSeedToolAndUpsertForceRejectNullAgentsLiteral 盯的是同一处死守卫的另外两个入口：
// SeedTool / UpsertToolForce 的 `if len(agents)==0` 对 json.Marshal(nil []string) 的
// "null"（4 字节）永不成立。目前生产调用方都传非 nil 切片，所以不可达；但它们与
// CreateCustomTool 同一个坑，改传 nil 就会再写出 JSONB 标量，这里一并钉住。
func TestSeedToolAndUpsertForceRejectNullAgentsLiteral(t *testing.T) {
	d, key := newToolAgentsTestDB(t)
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM tools WHERE key=$1`, key) })

	if err := d.SeedTool(key, "seeded", nil, json.RawMessage(`null`)); err != nil {
		t.Fatalf("SeedTool: %v", err)
	}
	assertAgentsIsArray(t, d, key, "SeedTool")

	if err := d.UpsertToolForce(key, "forced", nil, json.RawMessage(`null`)); err != nil {
		t.Fatalf("UpsertToolForce: %v", err)
	}
	assertAgentsIsArray(t, d, key, "UpsertToolForce")
}

// TestMigrateToolAgentsNullV1RewritesScalar 钉住存量清理：已有的 agents='null' 标量
// 必须被改写为 '[]'，否则 agents 页所有 agent 的「工具 N」都是 0。
func TestMigrateToolAgentsNullV1RewritesScalar(t *testing.T) {
	d, key := newToolAgentsTestDB(t)
	if _, err := d.Exec(`INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec)
VALUES ($1, false, 'legacy', '{}'::jsonb, 'null'::jsonb, true, 'command', '{}'::jsonb)`, key); err != nil {
		t.Fatalf("insert legacy row: %v", err)
	}

	// 清掉迁移标记，让迁移真的跑一次（隔离库是共享的，别的用例可能已置 done）。
	prev, had, err := d.GetSetting("tool_agents_null_v1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM settings WHERE key='tool_agents_null_v1'`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// 隔离库是共享的：用完把标记行还原成进来时的样子，别把别的用例的「已迁移」状态抽走。
		if had {
			_ = d.SetSetting("tool_agents_null_v1", prev)
			return
		}
		_, _ = d.Exec(`DELETE FROM settings WHERE key='tool_agents_null_v1'`)
	})
	if err := d.MigrateToolAgentsNullV1(); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	assertAgentsIsArray(t, d, key, "MigrateToolAgentsNullV1")
}
