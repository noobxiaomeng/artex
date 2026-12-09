package server

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
	actool "github.com/Autumn-27/norma/tool"
)

// TestExecPythonStartsFromShellBaseEnv：script 类自定义工具由服务端直接起 python，不经 SDK 的 Bash；
// 它的环境参数必须是「白名单基底 + 本次要叠的变量」这一整份（调用方用 agent.ShellChildEnv 拼），
// 平台进程里的密钥形状变量进不去。
// 2026-12-02 需求轴审查 I-2：这里原先 append(os.Environ(), …)，完全绕过白名单。
func TestExecPythonStartsFromShellBaseEnv(t *testing.T) {
	interp := detectPython()
	if interp == "" {
		t.Skip("python unavailable")
	}
	t.Setenv("ARTX_SCRIPT_PROBE_TOKEN", "leak-me")
	t.Setenv("ARTX_SCRIPT_PROBE_PLAIN", "plain-me")
	code := `import os
print("token=" + os.environ.get("ARTX_SCRIPT_PROBE_TOKEN", "<absent>"))
print("plain=" + os.environ.get("ARTX_SCRIPT_PROBE_PLAIN", "<absent>"))
print("tool=" + os.environ.get("TOOL_TARGET", ""))
print("extra=" + os.environ.get("ARTX_SCRIPT_PROBE_EXTRA", "<absent>"))
`
	out, err := execPython(context.Background(), interp, "test", code,
		map[string]any{"target": "example.com"}, t.TempDir(),
		agent.ShellChildEnv(nil, []string{"ARTX_SCRIPT_PROBE_EXTRA=kept"}), 10*time.Second)
	if err != nil {
		t.Fatalf("execPython error: %v", err)
	}
	for _, want := range []string{"token=<absent>", "plain=<absent>", "tool=example.com", "extra=kept"} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "leak-me") || strings.Contains(out, "plain-me") {
		t.Fatalf("script tool saw the platform environment:\n%s", out)
	}
}

func TestCommandToolUsesShellChildEnv(t *testing.T) {
	t.Setenv("ARTX_COMMAND_PROBE_TOKEN", "must-not-enter-tool-environment")
	old := commandToolBash
	t.Cleanup(func() { commandToolBash = old })
	called := false
	commandToolBash = func(_ context.Context, _ json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		called = true
		if tc == nil || tc.BaseEnv == nil {
			t.Fatal("命令型自定义工具的 BaseEnv 为空，会继承平台全量环境")
		}
		joined := strings.Join(tc.BaseEnv, "\n")
		if strings.Contains(joined, "ARTX_COMMAND_PROBE_TOKEN") || strings.Contains(joined, "must-not-enter-tool-environment") {
			t.Fatal("平台密钥形状变量进入命令型工具环境")
		}
		if !strings.Contains(joined, "PATH=") && !strings.Contains(joined, "Path=") {
			t.Fatal("白名单环境不应丢掉 PATH")
		}
		return actool.Result{}, nil
	}
	s := &Server{}
	_, err := s.runCommandTool(t.Context(), json.RawMessage(`{"command":"printf test"}`), nil, &actool.ToolContext{})
	if err != nil || !called {
		t.Fatalf("命令型工具没有走真实 Bash 接缝：called=%v err=%v", called, err)
	}
}
