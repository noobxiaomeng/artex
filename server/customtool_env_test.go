package server

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/agent"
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
