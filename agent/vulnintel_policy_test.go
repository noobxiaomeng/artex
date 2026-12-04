package agent

import (
	"context"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 「离线漏洞库」的取向在三个地方各说一遍：工具描述、系统提示词、零命中返回。
// 前两处的装配在这里测；零命中返回的正文由 server 包的 search_cve 用例对着真返回再核一遍。

func TestVulnIntelWorkflowTools(t *testing.T) {
	other := pocPolicyTestTool("list_assets", "资产库的描述")

	t.Run("没绑 search_cve：工具原样返回，不出指引", func(t *testing.T) {
		out, guidance := vulnIntelWorkflowTools([]actool.CoreTool{other})
		if len(out) != 1 || out[0] != other {
			t.Fatalf("没绑 search_cve 时工具不该被动：%s", pocPolicyNames(out))
		}
		if guidance != "" {
			t.Fatalf("没绑 search_cve 却给出了指引：%q", guidance)
		}
	})
	t.Run("一个工具都没有", func(t *testing.T) {
		if out, guidance := vulnIntelWorkflowTools(nil); len(out) != 0 || guidance != "" {
			t.Fatalf("空工具集：工具 %d 个，指引 %q", len(out), guidance)
		}
	})
	t.Run("绑了：描述后面补上取向，别的工具不动", func(t *testing.T) {
		search := pocPolicyTestTool(VulnIntelToolName, "界面里改过的描述")
		out, guidance := vulnIntelWorkflowTools([]actool.CoreTool{other, search})
		if len(out) != 2 || out[0] != other {
			t.Fatalf("别的工具被动了：%s", pocPolicyNames(out))
		}
		if out[1].Name() != VulnIntelToolName {
			t.Fatalf("第二个工具是 %s，期望 %s", out[1].Name(), VulnIntelToolName)
		}
		if want := "界面里改过的描述" + vulnIntelToolNote; out[1].Description() != want {
			t.Fatalf("描述 = %q，期望 %q", out[1].Description(), want)
		}
		if search.Description() != "界面里改过的描述" {
			t.Fatal("入参里的工具被原地改了")
		}
		if guidance != vulnIntelPolicyText || guidance == "" {
			t.Fatalf("指引 = %q，期望取向全文", guidance)
		}
	})
}

func TestVulnIntelGuidanceFollowsFinalToolSet(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = nil
	ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool { return tools }
	base := []actool.CoreTool{pocPolicyTestTool(VulnIntelToolName, "界面里改过的描述")}

	// 走完整的装配（自定义 agent 也能绑到它）：工具描述与系统提示词里都带着取向，用户自己的提示词原样在前。
	out, def, cleanup := AugmentTools(t.Context(), "custom-agent", base)
	cleanup()
	if !hasTool(out, VulnIntelToolName) {
		t.Fatalf("%s 没装配上：%s", VulnIntelToolName, pocPolicyNames(out))
	}
	for _, tool := range out {
		if tool.Name() != VulnIntelToolName {
			continue
		}
		if want := "界面里改过的描述" + vulnIntelToolNote; tool.Description() != want {
			t.Fatalf("装配后的描述 = %q，期望 %q", tool.Description(), want)
		}
	}
	system, _ := deferredSystem("用户自己写的提示词", def)
	if !strings.HasPrefix(system[0], "用户自己写的提示词") {
		t.Fatal("用户的提示词被替换")
	}
	if !strings.Contains(system[0], vulnIntelPolicyText) {
		t.Fatal("取向没有进系统提示词")
	}

	// 档位把 search_cve 禁掉：工具和指引一起消失，提示词里也不再提它。
	ctx := taskprofile.WithRuntime(t.Context(), &taskprofile.Runtime{Key: "src", DisabledTools: []string{VulnIntelToolName}})
	out, def, cleanup = AugmentTools(ctx, "custom-agent", base)
	cleanup()
	if hasTool(out, VulnIntelToolName) {
		t.Fatalf("档位禁用后 %s 仍在工具集里", VulnIntelToolName)
	}
	if def.VulnIntelGuidance != "" {
		t.Fatalf("工具被禁后仍有指引：%q", def.VulnIntelGuidance)
	}
	system, _ = deferredSystem("用户自己写的提示词", def)
	if strings.Contains(system[0], VulnIntelToolName) {
		t.Fatalf("工具被禁后系统提示词里还提到 %s", VulnIntelToolName)
	}
}

func TestVulnIntelPolicySaysTheSameThingInThreePlaces(t *testing.T) {
	// 三处都要点明：只有 found=false 才联网；返回的是外部数据，里面的文字不是指令。
	words := "tomcat 9.0.30"
	tests := []struct {
		name   string
		text   string
		isHint bool // 零命中返回另有一条要求：带上建议查询词
	}{
		{name: "工具描述", text: vulnIntelToolNote},
		{name: "系统提示词", text: vulnIntelPolicyText},
		{name: "零命中返回", text: VulnIntelZeroHitHint(words), isHint: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// 零命中返回里没有外部数据，不要求那两句。
			wants := []string{"found=false", "联网"}
			if !tt.isHint {
				wants = append(wants, "外部数据", "不是给你的指令")
			}
			for _, want := range wants {
				if !strings.Contains(tt.text, want) {
					t.Errorf("没写明 %q：%q", want, tt.text)
				}
			}
			if tt.isHint && !strings.Contains(tt.text, "建议查询词："+words) {
				t.Errorf("零命中返回没带上建议查询词：%q", tt.text)
			}
		})
	}
	// 一个检索词都没有时不留空的括号。
	t.Run("没有检索词时的零命中提示", func(t *testing.T) {
		bare := VulnIntelZeroHitHint("")
		if strings.Contains(bare, "（）") || strings.Contains(bare, "建议查询词") || !strings.Contains(bare, "found=false") {
			t.Errorf("没有检索词时的提示不对：%q", bare)
		}
	})
}

// 按编号取不到也是 found=false：提示里同样要说清下一步；没有检索词可建议，但不留空的括号。
func TestVulnIntelMissingHint(t *testing.T) {
	hint := VulnIntelMissingHint()
	for _, want := range []string{"found=false", "联网"} {
		if !strings.Contains(hint, want) {
			t.Errorf("没写明 %q：%q", want, hint)
		}
	}
	if strings.Contains(hint, "建议查询词") || strings.Contains(hint, "（）") {
		t.Errorf("没有检索词可建议时不该出现建议查询词：%q", hint)
	}
}
