package server

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// profileTestTool 造一个只带名字的假工具。
func profileTestTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: "fake " + name})
}

func profileTestHasTool(tools []actool.CoreTool, name string) bool {
	for _, t := range tools {
		if t != nil && t.Name() == name {
			return true
		}
	}
	return false
}

func profileTestHasString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func profileTestNanoName(prefix string) string {
	return prefix + strconv.FormatInt(time.Now().UnixNano(), 36)
}

// profileTestFixture 打开测试库、建临时技能目录、替换掉进程级 MCP 池，并把 planner 的
// 技能/MCP 可见性清空（cleanup 原样写回）。三条隔离纪律缺一条都会污染同库其他用例：
// SetAgentVisibilityKind 会整批替换该 agent 的 mcp 可见性，不清不还会冲掉真实配置。
func profileTestFixture(t *testing.T, skills map[string]string) (*db.DB, int64, *atomic.Int32) {
	t.Helper()
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() })
	assertIsolatedPostgres(t, pg)

	skillDir := t.TempDir()
	for dir, body := range skills {
		if err := os.MkdirAll(filepath.Join(skillDir, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(skillDir, dir, "SKILL.md"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wireAgentAugment(pg, skillDir, "", nil)
	t.Cleanup(func() { agent.ToolAugment = nil })

	ag, err := pg.GetAgentByKey("planner")
	if err != nil || ag == nil {
		t.Fatalf("planner agent missing: %v", err)
	}

	origSkills, _ := pg.AgentSkillNames(ag.ID)
	if err := pg.SetAgentSkillVisibility(ag.ID, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentSkillVisibility(ag.ID, origSkills) })

	origMCP, _ := pg.AgentVisible(ag.ID, "mcp")
	if err := pg.SetAgentVisibilityKind(ag.ID, "mcp", nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.SetAgentVisibilityKind(ag.ID, "mcp", origMCP) })

	// 假池：不真 spawn 子进程，用 spawn 计数断言「有没有去连」。
	var spawns atomic.Int32
	oldPool := mcpPoolGlobal
	mcpPoolGlobal = newTestPool(&spawns, &fakeClient{tools: []actool.CoreTool{profileTestTool("T-GATE-TOOL")}})
	t.Cleanup(func() { mcpPoolGlobal = oldPool })
	return pg, ag.ID, &spawns
}

func profileTestRuntime(rt *taskprofile.Runtime) context.Context {
	return taskprofile.WithRuntime(context.Background(), rt)
}

// TestAugmentToolsProfileRemovesSkills redteam 下看不到被剔除的技能，Skill 元工具仍在
// （因为还有别的可见技能）；不挂 Runtime 时两个都回来。
func TestAugmentToolsProfileRemovesSkills(t *testing.T) {
	pg, agentID, _ := profileTestFixture(t, map[string]string{
		"t-a": "---\nname: t-a\ndescription: skill a\n---\nalpha",
		"t-b": "---\nname: t-b\ndescription: skill b\n---\nbeta",
	})
	if err := pg.SetAgentSkillVisibility(agentID, []string{"t-a", "t-b"}); err != nil {
		t.Fatal(err)
	}

	rt := &taskprofile.Runtime{Key: "redteam", DisabledSkills: []string{"t-a"}}
	extra, def, cleanup := agent.ToolAugment(profileTestRuntime(rt), "planner")
	cleanup()
	if !profileTestHasTool(extra, "Skill") {
		t.Fatal("还有可见技能时必须保留 Skill 元工具")
	}
	if len(def.VisibleSkills) != 1 || def.VisibleSkills[0] != "t-b" {
		t.Fatalf("VisibleSkills 应只含 t-b，got %v", def.VisibleSkills)
	}

	extra, def, cleanup = agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if !profileTestHasTool(extra, "Skill") {
		t.Fatal("未挂档位时 Skill 元工具必须还在")
	}
	if len(def.VisibleSkills) != 2 || !profileTestHasString(def.VisibleSkills, "t-a") || !profileTestHasString(def.VisibleSkills, "t-b") {
		t.Fatalf("未挂档位时两个技能都必须可见，got %v", def.VisibleSkills)
	}
}

// TestAugmentToolsProfileRemovedSkillDoesNotPromoteItsMCPs 被剔除技能声明的 MCP 服务器
// 既不 spawn 也不进 Deferred/GlobalNames；对照组（不挂 Runtime）会真的去连它。
// 关掉前半段（不 spawn）后，服务器若还直接可见就会从「延迟锁定」变成「开局解锁」。
func TestAugmentToolsProfileRemovedSkillDoesNotPromoteItsMCPs(t *testing.T) {
	srvName := profileTestNanoName("t-gate-srv-")
	pg, agentID, spawns := profileTestFixture(t, map[string]string{
		"t-gate": "---\nname: t-gate\ndescription: skill g\nmcps: " + srvName + "\n---\ngate",
	})
	id, err := pg.SaveMCP(&db.MCPServer{
		Name: srvName, Transport: "stdio", Command: "true",
		Args: []byte(`[]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentVisibilityKind(agentID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentSkillVisibility(agentID, []string{"t-gate"}); err != nil {
		t.Fatal(err)
	}

	rt := &taskprofile.Runtime{Key: "redteam", DisabledSkills: []string{"t-gate"}}
	extra, def, cleanup := agent.ToolAugment(profileTestRuntime(rt), "planner")
	cleanup()
	if got := spawns.Load(); got != 0 {
		t.Fatalf("被剔除技能的 MCP 不该 spawn，spawns=%d", got)
	}
	if profileTestHasTool(extra, "T-GATE-TOOL") || profileTestHasString(def.Deferred, "T-GATE-TOOL") ||
		profileTestHasString(def.GlobalNames, "T-GATE-TOOL") {
		t.Fatalf("被剔除技能的 MCP 工具不该出现: extra=%v deferred=%v global=%v",
			len(extra), def.Deferred, def.GlobalNames)
	}

	// 对照组：不挂 Runtime → 真的去连（技能在这个 fixture 里是 skill-gated，所以只出现在
	// Deferred 而非 GlobalNames；断言用相对关系，不写「一定在全局名单里」）。
	extra, def, cleanup = agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if got := spawns.Load(); got == 0 {
		t.Fatal("对照组必须真的去连：证明确实是在测过滤，而不是连接失败")
	}
	if !profileTestHasTool(extra, "T-GATE-TOOL") || !profileTestHasString(def.Deferred, "T-GATE-TOOL") {
		t.Fatalf("对照组工具必须出现: extra=%v deferred=%v", len(extra), def.Deferred)
	}
	if profileTestHasString(def.GlobalNames, "T-GATE-TOOL") {
		t.Fatalf("技能声明的服务器是 skill-gated，不该进 GlobalNames: %v", def.GlobalNames)
	}
}

// TestAugmentToolsProfileMCPDisabled 直接可见的服务器被 DisabledMCP 点名：不 spawn、
// 不出现；不挂 Runtime 时会连上并全局开局解锁。
func TestAugmentToolsProfileMCPDisabled(t *testing.T) {
	srvName := profileTestNanoName("t-mcp-srv-")
	pg, agentID, spawns := profileTestFixture(t, nil)
	id, err := pg.SaveMCP(&db.MCPServer{
		Name: srvName, Transport: "stdio", Command: "true",
		Args: []byte(`[]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentVisibilityKind(agentID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}

	rt := &taskprofile.Runtime{Key: "redteam", DisabledMCP: []string{srvName}}
	extra, def, cleanup := agent.ToolAugment(profileTestRuntime(rt), "planner")
	cleanup()
	if got := spawns.Load(); got != 0 {
		t.Fatalf("被禁 MCP 不该 spawn，spawns=%d", got)
	}
	if profileTestHasTool(extra, "T-GATE-TOOL") || profileTestHasString(def.Deferred, "T-GATE-TOOL") ||
		profileTestHasString(def.GlobalNames, "T-GATE-TOOL") {
		t.Fatalf("被禁 MCP 的工具不该出现: deferred=%v global=%v", def.Deferred, def.GlobalNames)
	}

	extra, def, cleanup = agent.ToolAugment(context.Background(), "planner")
	cleanup()
	if got := spawns.Load(); got == 0 {
		t.Fatal("对照组必须真的去连")
	}
	if !profileTestHasTool(extra, "T-GATE-TOOL") || !profileTestHasString(def.GlobalNames, "T-GATE-TOOL") {
		t.Fatalf("对照组：直接可见且无技能声明的服务器必须开局解锁，got deferred=%v global=%v",
			def.Deferred, def.GlobalNames)
	}
}

// TestAugmentToolsProfileEmptyTablesMatchUnset general / src 的空禁用表必须与「未挂 Runtime」
// 逐项一致：技能可见集、MCP 工具、Deferred 与 GlobalNames 一个不多一个不少。
// 这条挡的是「空操作分支偷偷重排/复制/丢形状」的回归。
func TestAugmentToolsProfileEmptyTablesMatchUnset(t *testing.T) {
	srvName := profileTestNanoName("t-empty-srv-")
	pg, agentID, _ := profileTestFixture(t, map[string]string{
		"t-a": "---\nname: t-a\ndescription: skill a\n---\nalpha",
		"t-b": "---\nname: t-b\ndescription: skill b\n---\nbeta",
	})
	id, err := pg.SaveMCP(&db.MCPServer{
		Name: srvName, Transport: "stdio", Command: "true",
		Args: []byte(`[]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentSkillVisibility(agentID, []string{"t-a", "t-b"}); err != nil {
		t.Fatal(err)
	}
	if err := pg.SetAgentVisibilityKind(agentID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}

	snapshot := func(ctx context.Context) (names []string, deferred, global, skills []string) {
		extra, def, cleanup := agent.ToolAugment(ctx, "planner")
		cleanup()
		for _, tool := range extra {
			names = append(names, tool.Name())
		}
		return names, def.Deferred, def.GlobalNames, def.VisibleSkills
	}

	baseNames, baseDeferred, baseGlobal, baseSkills := snapshot(context.Background())
	// 非平凡性护栏：两侧都空时下面的相等断言毫无意义。先钉住「未挂 Runtime 时三入口都有货」。
	if !profileTestHasString(baseSkills, "t-a") || !profileTestHasString(baseSkills, "t-b") {
		t.Fatalf("fixture 无效：未挂档位时两个技能都应可见，got %v", baseSkills)
	}
	if !profileTestHasString(baseNames, "T-GATE-TOOL") {
		t.Fatalf("fixture 无效：未挂档位时 MCP 工具必须出现，got %v", baseNames)
	}
	if !profileTestHasString(baseGlobal, "T-GATE-TOOL") {
		t.Fatalf("fixture 无效：直接可见且无技能声明的服务器必须开局解锁，got %v", baseGlobal)
	}
	for _, key := range []string{"general", "src"} {
		t.Run(key, func(t *testing.T) {
			gotNames, gotDeferred, gotGlobal, gotSkills := snapshot(profileTestRuntime(&taskprofile.Runtime{Key: key}))
			// 三个入口分别比，失败信息直接指出是哪一入口漂了。
			if !profileTestSameStrings(gotSkills, baseSkills) {
				t.Fatalf("技能入口漂了: %v vs %v", gotSkills, baseSkills)
			}
			if !profileTestSameStrings(gotDeferred, baseDeferred) {
				t.Fatalf("Deferred 漂了: %v vs %v", gotDeferred, baseDeferred)
			}
			if !profileTestSameStrings(gotGlobal, baseGlobal) {
				t.Fatalf("GlobalNames 漂了: %v vs %v", gotGlobal, baseGlobal)
			}
			if !profileTestSameStrings(gotNames, baseNames) {
				t.Fatalf("工具入口漂了: %v vs %v", gotNames, baseNames)
			}
		})
	}
}

// TestAugmentToolsProfileRemovedSkillMCPReDeclaredByKeptSkill 被剔除技能声明的服务器，只要
// 还有保留下来的可见技能再声明它，就仍然连接——「减掉保留下来的技能再声明的服务器」这半句
// 不能漏，否则共用的服务器会被误伤。
func TestAugmentToolsProfileRemovedSkillMCPReDeclaredByKeptSkill(t *testing.T) {
	srvName := profileTestNanoName("t-shared-srv-")
	pg, agentID, spawns := profileTestFixture(t, map[string]string{
		"t-drop": "---\nname: t-drop\ndescription: dropped\nmcps: " + srvName + "\n---\ndrop",
		"t-kept": "---\nname: t-kept\ndescription: kept\nmcps: " + srvName + "\n---\nkeep",
	})
	id, err := pg.SaveMCP(&db.MCPServer{
		Name: srvName, Transport: "stdio", Command: "true",
		Args: []byte(`[]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentSkillVisibility(agentID, []string{"t-drop", "t-kept"}); err != nil {
		t.Fatal(err)
	}

	rt := &taskprofile.Runtime{Key: "redteam", DisabledSkills: []string{"t-drop"}}
	extra, def, cleanup := agent.ToolAugment(profileTestRuntime(rt), "planner")
	cleanup()
	if spawns.Load() == 0 {
		t.Fatal("保留下来的技能还在声明这个服务器，必须照常连接")
	}
	if !profileTestHasTool(extra, "T-GATE-TOOL") || !profileTestHasString(def.Deferred, "T-GATE-TOOL") {
		t.Fatalf("保留下来的技能声明 → 仍应作为 skill-gated 工具出现: extra=%v deferred=%v",
			len(extra), def.Deferred)
	}
	if len(def.VisibleSkills) != 1 || def.VisibleSkills[0] != "t-kept" {
		t.Fatalf("可见技能应只剩 t-kept，got %v", def.VisibleSkills)
	}
}

func profileTestSameStrings(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

// TestAugmentToolsProfileDisabledToolRemovesMCPTool DisabledTools 要能剔掉展开出来（连接成功
// 之后）的 MCP 工具名——这条在计划里没有用例，靠它把「工具展开后再过一遍」钉住。
func TestAugmentToolsProfileDisabledToolRemovesMCPTool(t *testing.T) {
	srvName := profileTestNanoName("t-tool-srv-")
	pg, agentID, spawns := profileTestFixture(t, nil)
	id, err := pg.SaveMCP(&db.MCPServer{
		Name: srvName, Transport: "stdio", Command: "true",
		Args: []byte(`[]`), Env: []byte(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatalf("save mcp: %v", err)
	}
	t.Cleanup(func() { _ = pg.DeleteMCP(id) })
	if err := pg.SetAgentVisibilityKind(agentID, "mcp", []int64{id}); err != nil {
		t.Fatal(err)
	}

	rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"T-GATE-TOOL"}}
	extra, def, cleanup := agent.ToolAugment(profileTestRuntime(rt), "planner")
	cleanup()
	if spawns.Load() == 0 {
		t.Fatal("服务器本身没被禁，应该照常连接")
	}
	if profileTestHasTool(extra, "T-GATE-TOOL") || profileTestHasString(def.Deferred, "T-GATE-TOOL") ||
		profileTestHasString(def.GlobalNames, "T-GATE-TOOL") {
		t.Fatalf("DisabledTools 必须剔掉展开后的 MCP 工具: deferred=%v global=%v", def.Deferred, def.GlobalNames)
	}
}
