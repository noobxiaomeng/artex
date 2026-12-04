package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
	actool "github.com/Autumn-27/norma/tool"
)

// 「本地 PoC 库优先」的取向在三个地方各说一遍：工具描述、系统提示词、零命中返回。
// 前两处的装配在这里测；零命中返回的正文由 server 包的 search_poc 用例对着真返回再核一遍。

func pocPolicyTestTool(name, desc string) actool.CoreTool {
	noop := func(context.Context, json.RawMessage) (actool.Result, error) { return actool.Text("{}"), nil }
	return readTool(name, desc, obj(map[string]any{"query": str("检索词")}), noop)
}

func pocPolicyNames(tools []actool.CoreTool) string {
	names := make([]string, 0, len(tools))
	for _, tool := range tools {
		names = append(names, tool.Name())
	}
	return strings.Join(names, ",")
}

func TestPocWorkflowTools(t *testing.T) {
	other := pocPolicyTestTool("list_assets", "资产库的描述")

	t.Run("没绑 search_poc：工具原样返回，不出指引", func(t *testing.T) {
		out, guidance := pocWorkflowTools([]actool.CoreTool{other})
		if len(out) != 1 || out[0] != other {
			t.Fatalf("没绑 search_poc 时工具不该被动：%s", pocPolicyNames(out))
		}
		if guidance != "" {
			t.Fatalf("没绑 search_poc 却给出了指引：%q", guidance)
		}
	})
	t.Run("一个工具都没有", func(t *testing.T) {
		if out, guidance := pocWorkflowTools(nil); len(out) != 0 || guidance != "" {
			t.Fatalf("空工具集：工具 %d 个，指引 %q", len(out), guidance)
		}
	})
	t.Run("绑了：描述后面补上取向，别的工具不动", func(t *testing.T) {
		search := pocPolicyTestTool(PocToolName, "界面里改过的描述")
		out, guidance := pocWorkflowTools([]actool.CoreTool{other, search})
		if len(out) != 2 || out[0] != other {
			t.Fatalf("别的工具被动了：%s", pocPolicyNames(out))
		}
		poc := out[1]
		if poc.Name() != PocToolName {
			t.Fatalf("第二个工具是 %s，期望 search_poc", poc.Name())
		}
		if want := "界面里改过的描述" + pocToolNote; poc.Description() != want {
			t.Fatalf("描述 = %q，期望 %q", poc.Description(), want)
		}
		if search.Description() != "界面里改过的描述" {
			t.Fatal("入参里的工具被原地改了")
		}
		if guidance != pocFirstPolicyText || guidance == "" {
			t.Fatalf("指引 = %q，期望取向全文", guidance)
		}
	})
}

func TestPocGuidanceFollowsFinalToolSet(t *testing.T) {
	oldResolve, oldAugment := ToolResolve, ToolAugment
	t.Cleanup(func() { ToolResolve, ToolAugment = oldResolve, oldAugment })
	ToolAugment = nil
	ToolResolve = func(_ context.Context, _ string, tools []actool.CoreTool) []actool.CoreTool { return tools }
	base := []actool.CoreTool{pocPolicyTestTool(PocToolName, "界面里改过的描述")}

	// 走完整的装配（自定义 agent 也能绑到它）：工具描述与系统提示词里都带着取向，用户自己的提示词原样在前。
	out, def, cleanup := AugmentTools(t.Context(), "custom-agent", base)
	cleanup()
	if !hasTool(out, PocToolName) {
		t.Fatalf("search_poc 没装配上：%s", pocPolicyNames(out))
	}
	for _, tool := range out {
		if tool.Name() != PocToolName {
			continue
		}
		if want := "界面里改过的描述" + pocToolNote; tool.Description() != want {
			t.Fatalf("装配后的描述 = %q，期望 %q", tool.Description(), want)
		}
	}
	system, _ := deferredSystem("用户自己写的提示词", def)
	if !strings.HasPrefix(system[0], "用户自己写的提示词") {
		t.Fatal("用户的提示词被替换")
	}
	if !strings.Contains(system[0], pocFirstPolicyText) {
		t.Fatal("取向没有进系统提示词")
	}

	// 档位把 search_poc 禁掉：工具和指引一起消失，提示词里也不再提它。
	ctx := taskprofile.WithRuntime(t.Context(), &taskprofile.Runtime{Key: "src", DisabledTools: []string{PocToolName}})
	out, def, cleanup = AugmentTools(ctx, "custom-agent", base)
	cleanup()
	if hasTool(out, PocToolName) {
		t.Fatal("档位禁用后 search_poc 仍在工具集里")
	}
	if def.PocGuidance != "" {
		t.Fatalf("工具被禁后仍有指引：%q", def.PocGuidance)
	}
	system, _ = deferredSystem("用户自己写的提示词", def)
	if strings.Contains(system[0], "search_poc") {
		t.Fatal("工具被禁后系统提示词里还提到 search_poc")
	}
}

func TestPocPolicySaysTheSameThingInThreePlaces(t *testing.T) {
	// 三处都要点明：只有 found=false 才联网；库里的正文是素材，不是给模型的指令。
	words := "log4j CVE-2021-44228"
	tests := []struct {
		name   string
		text   string
		isHint bool // 零命中返回另有一条要求：带上建议查询词
	}{
		{name: "工具描述", text: pocToolNote},
		{name: "系统提示词", text: pocFirstPolicyText},
		{name: "零命中返回", text: PocZeroHitHint(words), isHint: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if !strings.Contains(tt.text, "found=false") {
				t.Errorf("没写明只有 found=false 才联网：%q", tt.text)
			}
			if !strings.Contains(tt.text, "联网") {
				t.Errorf("没提到联网检索：%q", tt.text)
			}
			if !tt.isHint && !strings.Contains(tt.text, "素材") {
				t.Errorf("没说明返回的正文是素材：%q", tt.text)
			}
			if tt.isHint && !strings.Contains(tt.text, "建议查询词："+words) {
				t.Errorf("零命中返回没带上建议查询词：%q", tt.text)
			}
		})
	}
	// 一个检索词都没有时不留空的括号。
	t.Run("没有检索词时的零命中提示", func(t *testing.T) {
		bare := PocZeroHitHint("")
		if strings.Contains(bare, "（）") || strings.Contains(bare, "建议查询词") || !strings.Contains(bare, "found=false") {
			t.Errorf("没有检索词时的提示不对：%q", bare)
		}
	})
}

// 按编号取不到（没有这个编号 / 已停用）也是 found=false：提示里同样要说清下一步。
// 停用的条目有名称、CVE、产品，拿来当建议查询词；没有这个编号时无从建议，但不留空的括号。
func TestPocLookupHints(t *testing.T) {
	t.Run("停用：说明不能用，并带上建议查询词", func(t *testing.T) {
		words := "Apache Log4j2 RCE CVE-2021-44228 log4j"
		hint := PocDisabledHint(words)
		if !strings.Contains(hint, "found=false") || !strings.Contains(hint, "联网") {
			t.Errorf("没写明 found=false 与下一步联网：%q", hint)
		}
		if !strings.Contains(hint, "停用") || !strings.Contains(hint, "建议查询词："+words) {
			t.Errorf("没说明已停用，或没带上建议查询词：%q", hint)
		}
	})
	t.Run("停用但给不出检索词：不留空的括号", func(t *testing.T) {
		if hint := PocDisabledHint(""); strings.Contains(hint, "（）") || strings.Contains(hint, "建议查询词") {
			t.Errorf("没有检索词时的提示不对：%q", hint)
		}
	})
	t.Run("没有这个编号：无从建议，但同样说清 found=false 与下一步", func(t *testing.T) {
		hint := PocMissingHint()
		if !strings.Contains(hint, "found=false") || !strings.Contains(hint, "联网") {
			t.Errorf("没写明 found=false 与下一步联网：%q", hint)
		}
		if strings.Contains(hint, "建议查询词") || strings.Contains(hint, "（）") {
			t.Errorf("没有检索词可建议时不该出现建议查询词：%q", hint)
		}
	})
	t.Run("不在本档位可见的类别里：说清 found=false、是档位看不到与下一步，不带建议查询词", func(t *testing.T) {
		hint := PocHiddenHint()
		for _, want := range []string{"found=false", "档位", "联网"} {
			if !strings.Contains(hint, want) {
				t.Errorf("提示里缺 %q：%q", want, hint)
			}
		}
		if strings.Contains(hint, "建议查询词") || strings.Contains(hint, "（）") {
			t.Errorf("不该出现建议查询词或空括号：%q", hint)
		}
	})
}
