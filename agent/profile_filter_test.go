package agent

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// profileFakeTool 造一个只带名字的假工具（先例 agent/toolcatalog_test.go:53 用 actool.Build）。
func profileFakeTool(name string) actool.CoreTool {
	return actool.Build(actool.Spec{Name: name, Description: "fake " + name})
}

func profileToolNames(tools []actool.CoreTool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		if t == nil {
			out = append(out, "<nil>") // 空操作分支允许带 nil 元素，名字表要能表达它
			continue
		}
		out = append(out, t.Name())
	}
	return out
}

func profileSameStrings(got, want []string) bool {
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

// ---- 纯函数：nil / Key=="" 一律空操作（这一条防的是把老任务清空） ----

// TestFilterToolsNoOpWhenUnset 钉住铁律 1：未挂档位或 Runtime 无 key 时，工具表必须原样
// 返回同一个 slice（不复制、不重排、不剔 nil），否则老任务原本全量连通的工具会被清空。
func TestFilterToolsNoOpWhenUnset(t *testing.T) {
	tools := []actool.CoreTool{profileFakeTool("Bash"), nil, profileFakeTool("mcp__srv__scan"), profileFakeTool("set_goals")}
	for _, tc := range []struct {
		name string
		pr   *taskprofile.Runtime
	}{
		{name: "nil runtime", pr: nil},
		{name: "runtime without key", pr: &taskprofile.Runtime{}},
		{name: "empty key with disabled tables", pr: &taskprofile.Runtime{Key: "", DisabledTools: []string{"Bash"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FilterToolsByProfile(tc.pr, tools)
			if len(got) != len(tools) {
				t.Fatalf("空操作必须保持长度 %d，实际 %d", len(tools), len(got))
			}
			if &got[0] != &tools[0] {
				t.Fatalf("空操作必须返回入参同一 slice（不复制）")
			}
			if !profileSameStrings(profileToolNames(got), profileToolNames(tools)) {
				t.Fatalf("空操作改变了内容: %v → %v", profileToolNames(tools), profileToolNames(got))
			}
		})
	}
}

// TestFilterSkillNamesNoOpWhenUnset 钉住铁律 1 与「nil 与空切片不混淆」。
func TestFilterSkillNamesNoOpWhenUnset(t *testing.T) {
	names := []string{"t-a", "t-b"}
	for _, tc := range []struct {
		name string
		pr   *taskprofile.Runtime
	}{
		{name: "nil runtime", pr: nil},
		{name: "runtime without key", pr: &taskprofile.Runtime{}},
		{name: "empty key with disabled tables", pr: &taskprofile.Runtime{Key: "", DisabledSkills: []string{"t-a"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := FilterSkillNamesByProfile(tc.pr, names)
			if &got[0] != &names[0] || !profileSameStrings(got, names) {
				t.Fatalf("空操作必须原样返回 names，got %v", got)
			}
			if empty := []string{}; FilterSkillNamesByProfile(tc.pr, empty) == nil {
				t.Fatal("非 nil 空切片被压成 nil（形状必须保留）")
			}
			if FilterSkillNamesByProfile(tc.pr, nil) != nil {
				t.Fatal("nil 入参必须返回 nil，不得变成空切片")
			}
		})
	}
}

// TestMCPNameAllowedNoOpWhenUnset 钉住铁律 1：没有档位时任何 MCP 服务器都允许。
func TestMCPNameAllowedNoOpWhenUnset(t *testing.T) {
	for _, tc := range []struct {
		name string
		pr   *taskprofile.Runtime
	}{
		{name: "nil runtime", pr: nil},
		{name: "runtime without key", pr: &taskprofile.Runtime{}},
		{name: "empty key with disabled tables", pr: &taskprofile.Runtime{Key: "", DisabledMCP: []string{"burp"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, n := range []string{"burp", "fofa", "snoweyes", "mcp__x__y", ""} {
				if !MCPNameAllowed(tc.pr, n) {
					t.Fatalf("%s: 空操作必须允许 %q", tc.name, n)
				}
			}
		})
	}
}

// TestFilterToolsByProfileRemovesExactNames 只删列名项、保序、不误伤前缀。
func TestFilterToolsByProfileRemovesExactNames(t *testing.T) {
	rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"Bash"}}
	tools := []actool.CoreTool{
		profileFakeTool("Bash"),
		profileFakeTool("BashOutput"),
		profileFakeTool("Read"),
		profileFakeTool("mcp__srv__scan"),
	}
	got := profileToolNames(FilterToolsByProfile(rt, tools))
	want := []string{"BashOutput", "Read", "mcp__srv__scan"}
	if !profileSameStrings(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestFilterSkillNamesByProfile 按 skill 目录名精确剔除，保序。
// 用随版本带的两个真名字做夹具：fofa-src 精确剔除、web-fingerprint-fofa 不得被前缀误伤。
func TestFilterSkillNamesByProfile(t *testing.T) {
	rt := &taskprofile.Runtime{Key: "redteam", DisabledSkills: []string{"fofa-src"}}
	names := []string{"fofa-src", "fofa", "web-fingerprint-fofa", "api-recon"}
	got := FilterSkillNamesByProfile(rt, names)
	want := []string{"fofa", "web-fingerprint-fofa", "api-recon"}
	if !profileSameStrings(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// TestMCPNameAllowed 按 MCP 服务器名精确剔除：大小写与前缀都不匹配。
func TestMCPNameAllowed(t *testing.T) {
	rt := &taskprofile.Runtime{Key: "redteam", DisabledMCP: []string{"snoweyes"}}
	cases := map[string]bool{
		"snoweyes":  false,
		"burp":      true,
		"SnowEyes":  true,
		"snoweyes2": true,
	}
	for name, want := range cases {
		if got := MCPNameAllowed(rt, name); got != want {
			t.Errorf("MCPNameAllowed(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestAllowsTool 逐个判 SDK 会话层与 CoreTool 的禁用项；顺带钉住四个会话构造点用的
// sessionNetToolsFor：WebFetch / web_search / deepseek_search / deepseek_fetch 各按名字判。
func TestAllowsTool(t *testing.T) {
	t.Run("unset allows everything", func(t *testing.T) {
		for _, pr := range []*taskprofile.Runtime{nil, {}, {Key: ""}} {
			if !AllowsTool(pr, "WebFetch") || !AllowsTool(pr, "deepseek_fetch") {
				t.Fatal("未挂档位必须全部允许")
			}
		}
	})
	t.Run("exact match only", func(t *testing.T) {
		rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"Bash", "WebFetch"}}
		if AllowsTool(rt, "WebFetch") {
			t.Fatal("WebFetch 应被禁")
		}
		if !AllowsTool(rt, "BashOutput") {
			t.Fatal("Bash 被禁不得误伤 BashOutput（精确匹配）")
		}
	})
	t.Run("session layer gates", func(t *testing.T) {
		ws := WebSearchOpts{Enabled: true, Backend: "deepseek", DeepSeekAPIKey: "test-key"}
		off := sessionNetToolsFor(context.Background(), ws)
		if !off.AllowWebFetch || !off.AllowWebSearch {
			t.Fatalf("未挂档位时联网开关必须保持原状: %+v", off)
		}
		if got := profileToolNames(off.DeepSeek); !profileSameStrings(got, []string{"deepseek_search", "deepseek_fetch"}) {
			t.Fatalf("未挂档位时 deepseek 工具必须原样保留: %v", got)
		}

		rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"WebFetch", "web_search", "deepseek_fetch"}}
		gated := sessionNetToolsFor(taskprofile.WithRuntime(context.Background(), rt), ws)
		if gated.AllowWebFetch || gated.AllowWebSearch {
			t.Fatalf("被禁的联网开关必须关闭: %+v", gated)
		}
		if got := profileToolNames(gated.DeepSeek); !profileSameStrings(got, []string{"deepseek_search"}) {
			t.Fatalf("deepseek 两个名字必须分别判断，只禁 fetch 时 search 仍在: %v", got)
		}
	})
}

// TestRuntimeWithEmptyTablesFiltersNothing 档位挂上了、三张禁用表为空：四个函数都不删。
// 这里只钉「空表 = 不过滤」这一条性质（真 yaml 的对照见下面的
// TestShippedProfilesFofaSrcIsRedteamOnly）。
func TestRuntimeWithEmptyTablesFiltersNothing(t *testing.T) {
	rt := &taskprofile.Runtime{Key: "src"}
	tools := []actool.CoreTool{profileFakeTool("Bash"), profileFakeTool("mcp__srv__scan"), profileFakeTool("WebFetch")}
	if got := profileToolNames(FilterToolsByProfile(rt, tools)); !profileSameStrings(got, profileToolNames(tools)) {
		t.Fatalf("空表改变了工具集: %v", got)
	}
	skills := []string{"t-a", "t-b"}
	if got := FilterSkillNamesByProfile(rt, skills); !profileSameStrings(got, skills) {
		t.Fatalf("空表改变了技能可见集: %v", got)
	}
	for _, n := range []string{"burp", "fofa", "snoweyes"} {
		if !MCPNameAllowed(rt, n) {
			t.Fatalf("空表禁了 MCP %q", n)
		}
	}
	for _, n := range []string{"Bash", "WebFetch", "web_search", "deepseek_search"} {
		if !AllowsTool(rt, n) {
			t.Fatalf("空表禁了工具 %q", n)
		}
	}
}

// TestShippedProfilesFofaSrcIsRedteamOnly 用内嵌的真 yaml 过滤：fofa-src 在红队档被剔除。
// 2026-12-04 起随版本带的 skill 只剩 4 个，fofa-src 是唯一被档位禁用的（redteam.yaml 的 disabled_skills）；
// 通用档与 SRC 档的禁用表为空，四个 skill 全保留。谁改了这三份 yaml 的禁用表，这条就红。
func TestShippedProfilesFofaSrcIsRedteamOnly(t *testing.T) {
	all := []string{"api-recon", "playwright-cli", "fofa-src", "web-fingerprint-fofa"}
	cases := []struct {
		name string
		key  string
		want []string
	}{
		{"通用档全保留", "general", all},
		{"SRC 档全保留", "src", all},
		{"红队档剔除 fofa-src", "redteam", []string{"api-recon", "playwright-cli", "web-fingerprint-fofa"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			def, err := taskprofile.Load(c.key)
			if err != nil {
				t.Fatalf("Load(%s) 报错: %v", c.key, err)
			}
			got := FilterSkillNamesByProfile(taskprofile.RuntimeFromDefinition(def), all)
			if !profileSameStrings(got, c.want) {
				t.Fatalf("%s 档过滤后 = %v，want %v", c.key, got, c.want)
			}
		})
	}
}

// ---- 漏斗：过滤必须作用到 ToolResolve 注入出来的工具上（原计划在此处必红） ----

// TestAugmentToolsFiltersAfterAugment 钉住过滤位置：ToolAugment 的 extra（技能/MCP 工具）
// 与 ToolResolve 注入的 shell_* 都在覆盖范围内，幸存者必须原样还在。
// 把过滤放在 ToolAugment 之前、或者放在 ToolResolve 之前，本用例都会红。
func TestAugmentToolsFiltersAfterAugment(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{profileFakeTool("Bash"), profileFakeTool("mcp__srv__scan")}, DeferredInfo{}, nil
	}
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		return append(append([]actool.CoreTool{}, base...), profileFakeTool("shell_open"))
	}
	rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"Bash", "shell_open", "mcp__srv__scan"}}
	ctx := taskprofile.WithRuntime(context.Background(), rt)

	out, _, cleanup := AugmentTools(ctx, "worker", []actool.CoreTool{profileFakeTool("set_goals")})
	defer cleanup()
	got := profileToolNames(out)
	if !profileSameStrings(got, []string{"set_goals"}) {
		t.Fatalf("被禁工具必须全部剔除、幸存者保留，got %v", got)
	}
}

// TestResolveToolsFiltersBaseTools ResolveTools 的白名单只保留 base 原有的名字，所以「注入
// 的工具被挡掉」本来就会发生；这条测的是另一半：base 里本来就有的被禁工具必须被剔掉。
func TestResolveToolsFiltersBaseTools(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = nil
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool { return base }

	base := []actool.CoreTool{profileFakeTool("set_goals"), profileFakeTool("Bash")}
	rt := &taskprofile.Runtime{Key: "redteam", DisabledTools: []string{"Bash"}}
	out, _ := ResolveTools(taskprofile.WithRuntime(context.Background(), rt), "goals", base)
	if got := profileToolNames(out); !profileSameStrings(got, []string{"set_goals"}) {
		t.Fatalf("base 里原有的被禁工具必须剔除，got %v", got)
	}

	plain, _ := ResolveTools(context.Background(), "goals", base)
	if got := profileToolNames(plain); !profileSameStrings(got, []string{"set_goals", "Bash"}) {
		t.Fatalf("未挂档位时必须原样保留，got %v", got)
	}
}

// TestAugmentToolsProfileNoOpForOldTask ctx 不挂 Runtime（等价于未挂档位的老任务）：extra 与
// 注入全部保留，与改前逐字节一致——把 fail-closed 实现挡在门外。
func TestAugmentToolsProfileNoOpForOldTask(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = func(context.Context, string) ([]actool.CoreTool, DeferredInfo, func()) {
		return []actool.CoreTool{profileFakeTool("Bash"), profileFakeTool("mcp__srv__scan")}, DeferredInfo{}, nil
	}
	ToolResolve = func(_ context.Context, _ string, base []actool.CoreTool) []actool.CoreTool {
		return append(append([]actool.CoreTool{}, base...), profileFakeTool("shell_open"))
	}

	out, _, cleanup := AugmentTools(context.Background(), "worker", []actool.CoreTool{profileFakeTool("set_goals")})
	defer cleanup()
	want := []string{"set_goals", "Bash", "mcp__srv__scan", "shell_open"}
	if got := profileToolNames(out); !profileSameStrings(got, want) {
		t.Fatalf("老任务产物必须与改前一致，got %v, want %v", got, want)
	}
}
