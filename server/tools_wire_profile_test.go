package server

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/internal/dbtest"
	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 本文件补上「服务端装配面」的覆盖（评审要求的那一条）：agent 包只能断言「过滤位于
// ToolResolve 之后」这条性质，真实的 ToolResolve 闭包在 server/assembly.go 的 wireTools
// 里（注入领域工具 + 五个 shell_*）。agent 测试不能 import server（单向依赖），所以闭包
// 本身按 agent 绑定 + interactive_shell 到底注入了什么，只能在这里覆盖。
//
// 形状照 server/tools_wire_test.go 的 TestWireTools：真库 + wireTools + 领域注册表。

// 用 worker 当被测 agent：insert_assets（worker 绑定）与 record_fact 是它的领域工具，
// 五个 shell_* 由 interactive_shell 注入——三样都在同一次 ToolResolve 里产出。
//
// TestWireToolsProfileFilterDropsInjectedTools 钉住三件事：
//  1. wireTools 的 ToolResolve 会真的注入领域工具（insert_assets）与五个 shell_*；
//  2. FilterToolsByProfile 跟在 ToolResolve 之后，注入物同样按档剔除（不是只过滤调用方
//     传进来的 base）；
//  3. 没被禁的注入物（record_fact）不受牵连。
//
// 对照组（不挂 Runtime）断言注入物全在，证明是「档位过滤」而不是「注入根本没发生」。
func TestWireToolsProfileFilterDropsInjectedTools(t *testing.T) {
	pg, err := db.Open(dbtest.DSN(t))
	if err != nil {
		t.Fatalf("postgres unavailable: %v", err)
	}
	t.Cleanup(func() { _ = pg.Close() }) // 先登记 → 最后执行：删行的 Cleanup 跑完才关库
	assertIsolatedPostgres(t, pg)

	wireTools(pg, buildDomainReg(pg.Assets()))
	t.Cleanup(func() { agent.ToolResolve = nil })

	// interactive_shell 是 planner 行的库内开关（db/config.go:676）。开闸才能让
	// ToolResolve 注入五个 shell_*；cleanup 原样写回，避免污染同库其他用例。
	plannerRow, err := pg.GetAgentByKey("worker")
	if err != nil || plannerRow == nil {
		t.Fatalf("读取 worker agent: %v", err)
	}
	originalInteractiveShell := plannerRow.InteractiveShell
	if err := pg.SetAgentInteractiveShell("worker", true); err != nil {
		t.Fatalf("打开 worker 的 interactive_shell: %v", err)
	}
	t.Cleanup(func() { _ = pg.SetAgentInteractiveShell("worker", originalInteractiveShell) })
	// 有些用例是靠环境变量整族关掉交互 shell 的；这里要求它必须是「开」的状态。
	t.Setenv("AGENT_CORE_DISABLE_INTERACTIVE_SHELL", "0")

	shellNames := []string{}
	for _, tool := range actool.ShellSessionTools() {
		shellNames = append(shellNames, tool.Name())
	}
	if len(shellNames) != 5 {
		t.Fatalf("SDK 的 shell_* 工具族应含 5 个，实际 %d: %v", len(shellNames), shellNames)
	}

	base := []actool.CoreTool{actool.NewBash()}
	resolve := func(ctx context.Context) map[string]actool.CoreTool {
		tools, _, cleanup := agent.AugmentTools(ctx, "worker", base)
		cleanup()
		return names(tools)
	}

	// 对照组：不挂 Runtime → ToolResolve 的注入物全在。
	plain := resolve(context.Background())
	for _, want := range append(append([]string{}, shellNames...), "insert_assets", "record_fact") {
		if _, ok := plain[want]; !ok {
			t.Fatalf("未挂档位时注入物 %q 必须在（注入链本身失效了？），got %v", want, plainNamesOf(plain))
		}
	}

	// 挂红队档的禁用表：禁 insert_assets + 全部 shell_*。
	rt := &taskprofile.Runtime{
		Key:           "test-profile-filter",
		DisabledTools: append(append([]string{}, shellNames...), "insert_assets"),
	}
	filtered := resolve(taskprofile.WithRuntime(context.Background(), rt))
	for _, banned := range append(append([]string{}, shellNames...), "insert_assets") {
		if _, ok := filtered[banned]; ok {
			t.Fatalf("注入的工具 %q 没被档位过滤剔除（过滤没跟在 ToolResolve 之后？）", banned)
		}
	}
	if _, ok := filtered["record_fact"]; !ok {
		t.Fatalf("未禁的注入物 record_fact 被误删，got %v", plainNamesOf(filtered))
	}
}

func plainNamesOf(m map[string]actool.CoreTool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
