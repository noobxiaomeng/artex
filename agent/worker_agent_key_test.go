package agent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
)

// assemblyKeys 是一次 run 里三处装配各自用到的 agent 键。
type assemblyKeys struct{ augment, prompt, wrapup []string }

// TestWorkerAssemblesByOwnAgentKey 走真实构造路径（worker.Execute），用假模型抓它实际收到的系统提示与工具表：
// 设了专职 agent 键的 worker（认领 fofa_scout 路由意图的专属 slot）按这个键装配系统提示、技能 / MCP 与收尾词；
// 没设的照旧按 worker 装配。
func TestWorkerAssemblesByOwnAgentKey(t *testing.T) {
	defer profileNetStubAugment(t)()
	oldPrompt, oldWrapup := PromptOverride, WrapupOverride
	t.Cleanup(func() { PromptOverride, WrapupOverride = oldPrompt, oldWrapup })

	var keys assemblyKeys
	withoutDBPrompt := false
	ToolAugment = func(_ context.Context, agentKey string) ([]actool.CoreTool, DeferredInfo, func()) {
		keys.augment = append(keys.augment, agentKey)
		if agentKey != "fofa_scout" {
			return nil, DeferredInfo{}, func() {}
		}
		return []actool.CoreTool{profileFakeTool("scout_visible_tool")}, DeferredInfo{}, func() {}
	}
	PromptOverride = func(agentKey string) (string, bool) {
		keys.prompt = append(keys.prompt, agentKey)
		if withoutDBPrompt {
			return "", false
		}
		return "PROMPT-FOR-" + agentKey, true
	}
	WrapupOverride = func(agentKey string) (string, bool) {
		keys.wrapup = append(keys.wrapup, agentKey)
		return "", false
	}

	run := func(t *testing.T, agentKey string, deadline time.Duration) (string, []string, map[string][]string) {
		t.Helper()
		keys = assemblyKeys{}
		_, ts, expID, intent := profileNetStore(t)
		rec := &systemRecorderProvider{}
		w := NewWorker(rec, "test-model", t.TempDir(), nil, 0, 3)
		w.SetRunTimeout(30 * time.Second)
		w.SetAgentKey(agentKey)
		ctx := t.Context()
		if deadline > 0 {
			ctx = WithTaskClock(ctx, TaskClock{DeadlineUnix: time.Now().Add(deadline).Unix()})
		}
		if _, _, err := w.Execute(ctx, "scout-slot", expID, nil, ts, intent, nil, nil, nil, nil); err != nil {
			t.Fatalf("worker.Execute: %v", err)
		}
		byKey := map[string][]string{"技能 / MCP": keys.augment, "系统提示": keys.prompt, "收尾词": keys.wrapup}
		return rec.system, rec.tools, byKey
	}

	t.Run("专职 agent：提示、技能 / MCP、收尾词都按自己的键", func(t *testing.T) {
		sys, tools, byKey := run(t, "fofa_scout", 0)
		if !strings.Contains(sys, "PROMPT-FOR-fofa_scout") || strings.Contains(sys, "PROMPT-FOR-worker") {
			t.Fatalf("专职 worker 的系统提示没有按自己的键装配：\n%s", sys)
		}
		if !slices.Contains(tools, "scout_visible_tool") {
			t.Fatalf("专职 worker 没拿到按自己的键才可见的工具：%v", tools)
		}
		for name, got := range byKey {
			if !slices.Contains(got, "fofa_scout") || slices.Contains(got, "worker") {
				t.Fatalf("%s没有按专职 agent 的键装配：%v", name, got)
			}
		}
	})
	t.Run("普通 worker：照旧按 worker", func(t *testing.T) {
		sys, tools, byKey := run(t, "", 0)
		if !strings.Contains(sys, "PROMPT-FOR-worker") || strings.Contains(sys, "PROMPT-FOR-fofa_scout") {
			t.Fatalf("普通 worker 的系统提示变了：\n%s", sys)
		}
		if slices.Contains(tools, "scout_visible_tool") {
			t.Fatalf("普通 worker 拿到了只对专职 agent 可见的工具：%v", tools)
		}
		for name, got := range byKey {
			if len(got) == 0 || slices.Contains(got, "fofa_scout") {
				t.Fatalf("%s的装配键不对：%v", name, got)
			}
		}
	})
	// 换成按自己的键装配之后，运行合同（taskWorkflowContract）也是按键取的：专职 agent 由 worker 执行，
	// 那一段不能跟着键一起丢了。
	t.Run("专职 agent：系统提示里仍带执行者的任务模式运行合同", func(t *testing.T) {
		sys, _, _ := run(t, "fofa_scout", 0)
		if !strings.Contains(sys, "【任务模式运行合同】") || !strings.Contains(sys, "先检查意图的上游证据") {
			t.Fatalf("专职 worker 丢了任务模式运行合同：\n%s", sys)
		}
	})
	t.Run("专职 agent：库里没有它的正文时用它自己的内置默认，不落回 worker 模板", func(t *testing.T) {
		withoutDBPrompt = true
		sys, _, _ := run(t, "fofa_scout", 0)
		if !strings.Contains(sys, "专职认领 FOFA 资产收集类意图") || strings.Contains(sys, "(work agent)") {
			t.Fatalf("专职 worker 没有用自己的内置默认提示：\n%s", sys)
		}
	})
	// 任务带截止时间时收尾走的是另一条路（按任务到点挑词），那条路也要按专职 agent 自己的键。
	t.Run("专职 agent：任务带截止时间时收尾词同样按自己的键", func(t *testing.T) {
		_, _, byKey := run(t, "fofa_scout", 20*time.Second)
		if !slices.Contains(byKey["收尾词"], "fofa_scout") || slices.Contains(byKey["收尾词"], "worker") {
			t.Fatalf("带截止时间的收尾词没有按专职 agent 的键装配：%v", byKey["收尾词"])
		}
	})
}
