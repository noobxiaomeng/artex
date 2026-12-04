package server

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
)

func newFofaScoutTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn := dbtest.DSN(t)
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	// 自开的池核验实连的是 artex_test（db.Open 不核对库名，见评审 #5）。
	assertIsolatedPostgres(t, pg)
	s := &Server{ctx: ctx, m: &Manager{pg: pg, dir: t.TempDir(), tasks: map[string]*Task{}},
		chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{},
		taskAgents: map[string]*taskAgentBundle{}}
	return s, pg
}

func TestSeedFofaScoutIdempotent(t *testing.T) {
	s, pg := newFofaScoutTestServer(t)
	// 清态：测试库状态跨 run 持久，前序 run 可能禁用了行；seed 核心段由 flag
	// 保护、不恢复既有行的 enabled（那正是期望语义），故本测试自行归位。
	if _, err := pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatal(err)
	}
	// 测试库可能没有 fofa MCP server 行：造一个（行已存在则回读），验证 seed 的 MCP 授权逻辑。
	var mcpID int64
	err := pg.QueryRow(`INSERT INTO mcp_servers(name,transport,enabled) VALUES ('fofa','stdio',true)
		ON CONFLICT DO NOTHING RETURNING id`).Scan(&mcpID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatal(err)
	}
	if mcpID == 0 {
		if err := pg.QueryRow(`SELECT id FROM mcp_servers WHERE name='fofa'`).Scan(&mcpID); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = pg.Exec(`DELETE FROM agent_visibility WHERE resource_id=$1 AND resource_kind='mcp'`, mcpID)
	})
	// 与启动顺序一致：先播种 PoC 工具（search_poc 的行这时才在），再播 fofa_scout。
	if err := s.seedPocTools(); err != nil {
		t.Fatalf("seed poc tools: %v", err)
	}

	for range 2 { // 幂等：二次 seed 不报错、不重复
		if err := s.seedFofaScout(); err != nil {
			t.Fatalf("seed: %v", err)
		}
	}

	var id int64
	var enabled bool
	if err := pg.QueryRow(`SELECT id, enabled FROM agents WHERE key=$1`, FofaScoutAgentKey).Scan(&id, &enabled); err != nil {
		t.Fatalf("agent row: %v", err)
	}
	if !enabled {
		t.Fatal("fofa_scout agent should be enabled")
	}
	var versions int
	if err := pg.QueryRow(`SELECT count(*) FROM agent_prompts WHERE agent_id=$1`, id).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 1 {
		t.Fatalf("prompt versions=%d, want 1 (seed must not duplicate)", versions)
	}

	// 工具绑定：资产收集核心工具对 fofa_scout 开放；外加 search_poc（识别出产品后查本地 PoC 库）。
	for _, tool := range []string{"insert_assets", "list_assets", "record_fact", "list_companies", "search_poc"} {
		var has bool
		if err := pg.QueryRow(`SELECT agents ? $1 FROM tools WHERE key=$2`, FofaScoutAgentKey, tool).Scan(&has); err != nil {
			t.Fatalf("tool %s: %v", tool, err)
		}
		if !has {
			t.Fatalf("tool %s should bind fofa_scout", tool)
		}
	}

	// MCP 可见性：fofa server 直授 fofa_scout 与 worker（worker=存疑验证通道）。
	for _, agentKey := range []string{FofaScoutAgentKey, "worker"} {
		var has bool
		if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM agent_visibility v JOIN agents a ON a.id=v.agent_id
			WHERE a.key=$1 AND v.resource_kind='mcp' AND v.resource_id=$2 AND v.enabled)`, agentKey, mcpID).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if !has {
			t.Fatalf("mcp fofa should be visible to %s", agentKey)
		}
	}

	// skill 可见性：fofa-src/web-fingerprint-fofa 给 fofa_scout；worker 的
	// web-fingerprint-fofa 收窄。
	for _, skill := range []string{"fofa-src", "web-fingerprint-fofa"} {
		var has bool
		if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id
			WHERE a.key=$1 AND v.skill_name=$2 AND v.enabled)`, FofaScoutAgentKey, skill).Scan(&has); err != nil {
			t.Fatal(err)
		}
		if !has {
			t.Fatalf("skill %s should be visible to fofa_scout", skill)
		}
	}
	var workerFofaSkill bool
	if err := pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM agent_skill_visibility v JOIN agents a ON a.id=v.agent_id
		WHERE a.key='worker' AND v.skill_name='web-fingerprint-fofa' AND v.enabled)`).Scan(&workerFofaSkill); err != nil {
		t.Fatal(err)
	}
	if workerFofaSkill {
		t.Fatal("web-fingerprint-fofa should be narrowed away from worker")
	}

	// planner/worker 提示词幂等追加路由/存疑纪律段。
	for _, key := range []string{"planner", "worker"} {
		var tmpl string
		if err := pg.QueryRow(`SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id
			WHERE a.key=$1`, key).Scan(&tmpl); err != nil {
			t.Fatalf("prompt %s: %v", key, err)
		}
		if !strings.Contains(tmpl, "fofa-scout-routing-v1") {
			t.Fatalf("%s prompt missing fofa-scout-routing-v1 marker", key)
		}
	}
}

func TestFofaScoutAgentEnabledFollowsAgentRow(t *testing.T) {
	s, pg := newFofaScoutTestServer(t)
	// 直接控制 agents 行验证跟随行为（测试库状态跨 run 持久，不依赖 seed 建行；
	// seed 的核心段由 flag 保护，不会重置既有行的 enabled——那正是期望语义）。
	if _, err := pg.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled)
VALUES ($1,'FOFA 资产收集','t','worker',false,false)
ON CONFLICT (key) DO UPDATE SET enabled=false`, FofaScoutAgentKey); err != nil {
		t.Fatal(err)
	}
	if s.m.fofaScoutAgentEnabled() {
		t.Fatal("fofa slot should be disabled while agent row disabled/absent")
	}
	if _, err := pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatal(err)
	}
	if !s.m.fofaScoutAgentEnabled() {
		t.Fatal("fofa slot should be enabled once agent row is enabled")
	}
	if _, err := pg.Exec(`UPDATE agents SET enabled=false WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatal(err)
	}
	if s.m.fofaScoutAgentEnabled() {
		t.Fatal("fofa slot should follow agents.enabled=false")
	}
}

func TestDedicatedWorkerForTask(t *testing.T) {
	s, pg := newFofaScoutTestServer(t)
	if err := s.seedFofaScout(); err != nil {
		t.Fatal(err)
	}
	// 前序测试可能把行禁用；本测试只关心 worker 解析，先确保启用。
	if _, err := pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, FofaScoutAgentKey); err != nil {
		t.Fatal(err)
	}
	task := &Task{ID: "test-fofa-scout-dedicated"}
	w, err := s.dedicatedWorkerForTask(task, FofaScoutAgentKey)
	if err != nil || w == nil {
		t.Fatalf("worker=%v err=%v, want non-nil", w, err)
	}
	// 专属 slot 的 worker 必须带着专职 agent 的键：执行期按它装配系统提示、技能 / MCP 与收尾词。
	if got := w.AgentKey(); got != FofaScoutAgentKey {
		t.Fatalf("专职 worker 的装配键 = %q，想要 %q", got, FofaScoutAgentKey)
	}
	// 未知 agent key 必须失败，防止 slot 配置漂移静默落到普通 worker。
	if _, err := s.dedicatedWorkerForTask(task, "no_such_agent"); err == nil {
		t.Fatal("unknown agent should error")
	}
	// 缓存命中：二次取同一 worker 实例。
	w2, err := s.dedicatedWorkerForTask(task, FofaScoutAgentKey)
	if err != nil || w2 != w {
		t.Fatalf("second resolve should reuse worker: same=%v err=%v", w2 == w, err)
	}
}
