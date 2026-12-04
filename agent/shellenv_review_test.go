package agent

import (
	"slices"
	"strings"
	"testing"
)

// TestShellChildEnv：给「模型可触发、但不经 SDK 的 Bash 工具起的子进程」用的环境（script 类自定义工具等）
// 也要从执行者 shell 的白名单出发，再叠这次调用要加的变量。2026-12-02 晚两轴审查 I-2 / F4。
func TestShellChildEnv(t *testing.T) {
	t.Setenv("ARTEX_CHILD_PROBE_TOKEN", "leak-me") // 名字像密钥：硬线
	t.Setenv("ARTEX_CHILD_PROBE_PLAIN", "plain-me")
	t.Setenv("ARTEX_SHELL_ENV_ALLOW", "ARTEX_CHILD_PROBE_ALLOWED")
	t.Setenv("ARTEX_CHILD_PROBE_ALLOWED", "allowed")
	t.Setenv("JAVA_HOME", `C:\java`)

	env := ShellChildEnv(nil, []string{"TOOL_X=1", "JAVA_HOME=C:/other"})

	if slices.Contains(env, "ARTEX_CHILD_PROBE_TOKEN=leak-me") || slices.Contains(env, "ARTEX_CHILD_PROBE_PLAIN=plain-me") {
		t.Fatalf("白名单外的变量不该进子进程环境：%q", env)
	}
	for _, want := range []string{"ARTEX_CHILD_PROBE_ALLOWED=allowed", "TOOL_X=1"} {
		if !slices.Contains(env, want) {
			t.Fatalf("子进程环境里缺 %q：%q", want, env)
		}
	}
	// 追加的变量排在基底后面：同名时后者生效。
	if env[len(env)-1] != "JAVA_HOME=C:/other" {
		t.Fatalf("追加的变量应当排在最后：%q", env)
	}
	if !strings.Contains(strings.Join(env, "\n"), "JAVA_HOME=C:\\java") {
		t.Fatalf("基底里的工具链目录变量应当保留：%q", env)
	}

	// 调用方给了基底就用它（SDK 的 ToolContext.BaseEnv），不另取当前进程的环境。
	got := ShellChildEnv([]string{"PATH=/bin"}, []string{"TOOL_X=1"})
	if len(got) != 2 || got[0] != "PATH=/bin" || got[1] != "TOOL_X=1" {
		t.Fatalf("给了基底时应当只以它为起点，得到 %q", got)
	}
}

// TestShellEnvExplicitExceptionForAgentSocket：密钥形状的硬线有一个由运维显式放行的出口，只认两个已知无害的
// 名字（ssh-agent 的 socket 路径与进程号，本身不含密钥）。不写进 ARTEX_SHELL_ENV_ALLOW 就不留；别的密钥形状
// 名字写进去也照样不留。规范轴 F6：SSH_AUTH_SOCK 被 AUTH 子串硬线掉，worker 里 ssh-agent 转发失效。
func TestShellEnvExplicitExceptionForAgentSocket(t *testing.T) {
	environ := []string{
		"PATH=/bin", "SSH_AUTH_SOCK=/tmp/ssh.sock", "SSH_AGENT_PID=42", "GITHUB_MCP_CLIENT_SECRET=s3cr3t", "NPM_TOKEN=t0ken",
	}
	if got := shellBaseEnvFrom(environ, ""); !slices.Equal(got, []string{"PATH=/bin"}) {
		t.Fatalf("不显式放行时不该留 agent 的变量：%q", got)
	}
	got := shellBaseEnvFrom(environ, "SSH_AUTH_SOCK,ssh_agent_pid,NPM_TOKEN,GITHUB_MCP_CLIENT_SECRET")
	want := []string{"PATH=/bin", "SSH_AUTH_SOCK=/tmp/ssh.sock", "SSH_AGENT_PID=42"}
	if !slices.Equal(got, want) {
		t.Fatalf("显式放行后只该多出 agent 的两个变量，得到 %q", got)
	}
}
