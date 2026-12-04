package server

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	actool "github.com/Autumn-27/norma/tool"
)

// TestWireToolsConcludeToolFollowsTheGate 走真实装配闭包（wireTools：播种 + 按 tools 行过滤 + 按绑定
// 注入）钉住收束工具在生产里的三件事：
//  1. 目录里有它的行，默认只绑 planner——管理页看得见、停得了；
//  2. 只有闸开的规划器拿到它；闸关的规划器即便 tools 行绑着 planner，也不能经「按绑定注入」那条路
//     混进来（否则按档位门控形同虚设）；
//  3. 管理员解绑或停用之后，闸开也装配不上。
//
// 另外钉一个事实：内置工具的描述最终取自 tools 行。「只做中高危」的闸说明因此不放在 add_intent 的
// 描述里，而是走系统提示（agent/impact.go 的 impactGuidance）；哪天这条断言不成立了，那个取舍要重想。
func TestWireToolsConcludeToolFollowsTheGate(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() }) // 先登记 → 最后执行：还原行的 Cleanup 跑完才关库
	assertIsolatedPostgres(t, pg)

	// wireTools 改写两个包级钩子（装配与解析），都得还原——留着会漏给同包后面的用例。
	augment, resolve := agent.ToolAugment, agent.ToolResolve
	wireTools(pg, buildDomainReg(pg.Assets()))
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve = augment, resolve })
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "1")

	row, err := pg.GetTool(db.ConcludeToolName)
	if err != nil || row == nil {
		t.Fatalf("%s 没有进工具目录: row=%v err=%v", db.ConcludeToolName, row, err)
	}
	if !row.Enabled || len(row.Agents) != 1 || row.Agents[0] != "planner" {
		t.Fatalf("%s 目录行 = enabled %v agents %v, want enabled + exactly [planner]", db.ConcludeToolName, row.Enabled, row.Agents)
	}
	t.Cleanup(func() { _ = pg.UpsertToolForce(row.Key, row.Description, row.Schema, mustJSON(row.Agents)) })

	gated := agent.NewToolSet(nil, "")
	gated.SetSrcLowGate(func() bool { return true })
	plain := agent.NewToolSet(nil, "")
	ctx := context.Background()
	plannerTools := func(ts *agent.ToolSet) map[string]actool.CoreTool {
		return names(agent.ToolResolve(ctx, "planner", ts.PlannerTools()))
	}

	if _, ok := plannerTools(gated)[db.ConcludeToolName]; !ok {
		t.Fatalf("闸开的规划器没拿到 %s", db.ConcludeToolName)
	}
	if _, ok := plannerTools(plain)[db.ConcludeToolName]; ok {
		t.Fatalf("闸关的规划器拿到了 %s（按绑定注入绕过了闸？）", db.ConcludeToolName)
	}
	for _, key := range []string{"worker", "mainagent"} {
		base := agent.NewToolSet(nil, "")
		base.SetSrcLowGate(func() bool { return true }) // 闸开的任务里，别的 agent 也不该有
		var list []actool.CoreTool
		if key == "worker" {
			list = base.WorkerTools()
		} else {
			list = base.MainAgentTools()
		}
		if _, ok := names(agent.ToolResolve(ctx, key, list))[db.ConcludeToolName]; ok {
			t.Fatalf("%s 没绑 %s，却装配上了", db.ConcludeToolName, key)
		}
	}
	if add := plannerTools(gated)["add_intent"]; add == nil {
		t.Fatal("闸开的规划器丢了 add_intent")
	} else if strings.Contains(add.Description(), "只做中高危") {
		t.Fatalf("add_intent 的描述没有被 tools 行覆盖（%q）：闸说明现在能经工具描述到达模型，影响优先文案不必再走系统提示", add.Description())
	}

	// 管理员解绑 / 停用：闸开也装配不上。
	if err := pg.UpdateTool(db.ConcludeToolName, row.Description, row.Schema, mustJSON([]string{}), true); err != nil {
		t.Fatal(err)
	}
	if _, ok := plannerTools(gated)[db.ConcludeToolName]; ok {
		t.Fatalf("解绑后 %s 仍被装配上", db.ConcludeToolName)
	}
	if err := pg.UpdateTool(db.ConcludeToolName, row.Description, row.Schema, mustJSON(row.Agents), false); err != nil {
		t.Fatal(err)
	}
	if _, ok := plannerTools(gated)[db.ConcludeToolName]; ok {
		t.Fatalf("停用后 %s 仍被装配上", db.ConcludeToolName)
	}
}
