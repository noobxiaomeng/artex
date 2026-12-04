package agent

import (
	"strings"
	"testing"
)

// TestDedicatedRegistrationIssues 专职 agent 的两张表各缺一半都要报出来：能被意图路由却没登记
// （执行期静默落回 worker 模板、没有运行合同）、登记了却路由不到、提示词是空白。
func TestDedicatedRegistrationIssues(t *testing.T) {
	if issues := dedicatedRegistrationIssues(map[string]string{"a": "prompt-a", "b": "prompt-b"}, map[string]bool{"a": true, "b": true}); len(issues) != 0 {
		t.Fatalf("两张表一致时不应有问题，实际: %v", issues)
	}

	issues := dedicatedRegistrationIssues(map[string]string{"a": "prompt-a"}, map[string]bool{"a": true, "b": true})
	if len(issues) != 1 {
		t.Fatalf("能路由却没登记应报一条，实际: %v", issues)
	}
	if !strings.Contains(issues[0], `"b"`) || !strings.Contains(issues[0], "dedicatedPromptDefaults") {
		t.Errorf("应点名漏登记的 key 与登记表，实际: %s", issues[0])
	}

	issues = dedicatedRegistrationIssues(map[string]string{"a": "prompt-a", "c": "prompt-c"}, map[string]bool{"a": true})
	if len(issues) != 1 {
		t.Fatalf("登记了却路由不到应报一条，实际: %v", issues)
	}
	if !strings.Contains(issues[0], `"c"`) || !strings.Contains(issues[0], "intentAgentAllowlist") {
		t.Errorf("应点名漏白名单的 key 与白名单，实际: %s", issues[0])
	}

	if issues := dedicatedRegistrationIssues(map[string]string{"a": " \n"}, map[string]bool{"a": true}); len(issues) != 1 {
		t.Fatalf("提示词是空白等同没登记，应报一条，实际: %v", issues)
	}

	// 多条问题按 key 排序，输出稳定；同一条问题只报一次。
	issues = dedicatedRegistrationIssues(map[string]string{"c": "prompt-c"}, map[string]bool{"b": true, "a": true})
	if len(issues) != 3 {
		t.Fatalf("应报三条（两条漏登记 + 一条漏白名单），实际: %v", issues)
	}
	if !strings.Contains(issues[0], `"a"`) || !strings.Contains(issues[1], `"b"`) || !strings.Contains(issues[2], `"c"`) {
		t.Errorf("问题应按 key 排序，实际: %v", issues)
	}
}

// TestDedicatedAgentTablesConsistent 真实的两张表对得上；装配自检（scripts/task-tools-check）
// 报的就是它，新增专职 agent 时漏登记在这里和自检里都会红。
func TestDedicatedAgentTablesConsistent(t *testing.T) {
	if issues := DedicatedAgentRegistrationIssues(); len(issues) != 0 {
		t.Fatalf("专职 agent 登记表与意图路由白名单不一致: %v", issues)
	}
	if !IsDedicatedAgent("fofa_scout") {
		t.Fatal("fofa_scout 应登记为专职 agent")
	}
	if IsDedicatedAgent("worker") || IsDedicatedAgent("") {
		t.Fatal("普通 worker 与空键不是专职 agent")
	}
	if systemDefault("fofa_scout") != FofaScoutDefaultPrompt {
		t.Fatal("fofa_scout 的内置默认提示应是它自己的，不能落回 worker 模板")
	}
	if systemDefault("worker") != workerDefaultTmpl {
		t.Fatal("普通 worker 的内置默认提示应是 worker 模板")
	}
}
