package agent

import (
	"context"
	"encoding/json"
	"iter"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 本文件的用例钉住执行者 shell 的「基底环境」（shellenv.go）：Bash 子进程只从白名单出发，平台进程环境里
// 其余的东西（密钥形状的、别的工具自己的目录变量）不再继承；运维可以用 ARTEX_SHELL_ENV_ALLOW 追加名字。

// TestShellEnvKept 是「这个名字留不留」的矩阵：Windows 登录会话的标准变量与定位工具链的 *_HOME / *PATH /
// *_ROOT 留；密钥形状的名字一律不留（后缀规则救不了它）；别的都不留。
func TestShellEnvKept(t *testing.T) {
	cases := []struct {
		name    string
		varName string
		want    bool
	}{
		{name: "标准变量 PATH（大小写混写）", varName: "Path", want: true},
		{name: "标准变量 SYSTEMROOT", varName: "SYSTEMROOT", want: true},
		{name: "标准变量 PROGRAMFILES(X86)", varName: "ProgramFiles(x86)", want: true},
		{name: "标准变量 PSModulePath", varName: "PSModulePath", want: true},
		{name: "标准变量 USERNAME", varName: "USERNAME", want: true},
		{name: "工具链目录 JAVA_HOME", varName: "JAVA_HOME", want: true},
		{name: "工具链目录 PLAYWRIGHT_BROWSERS_PATH", varName: "PLAYWRIGHT_BROWSERS_PATH", want: true},
		{name: "工具链目录 GOROOT", varName: "GOROOT", want: true},
		{name: "密钥形状 GITHUB_MCP_CLIENT_SECRET", varName: "GITHUB_MCP_CLIENT_SECRET", want: false},
		{name: "密钥形状（小写）aws_secret_access_key", varName: "aws_secret_access_key", want: false},
		{name: "密钥形状 FOFA_KEY", varName: "FOFA_KEY", want: false},
		{name: "密钥形状 NUCLEI_TOKEN", varName: "NUCLEI_TOKEN", want: false},
		{name: "密钥形状的名字即使带 _HOME 后缀也不留", varName: "TOKEN_HOME", want: false},
		{name: "别的工具的目录变量 ZCODE_DATA_BASE_DIR", varName: "ZCODE_DATA_BASE_DIR", want: false},
		{name: "RUSTUP_DIST_SERVER", varName: "RUSTUP_DIST_SERVER", want: false},
		{name: "ONEDRIVE", varName: "ONEDRIVE", want: false},
		{name: "追加名单变量自己也不进 shell", varName: shellEnvAllowVar, want: false},
		{name: "空名字", varName: "", want: false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shellEnvKept(c.varName); got != c.want {
				t.Fatalf("shellEnvKept(%q) = %v，期望 %v", c.varName, got, c.want)
			}
		})
	}
}

// TestShellBaseEnvFrom 钉住从一份环境里挑白名单的结果：只留白名单的条目（原文不动、顺序不变），
// 值里的等号不切坏，没有名字的条目（Windows 的 =C:=…）丢掉，追加名单里密钥形状的名字拒绝。
func TestShellBaseEnvFrom(t *testing.T) {
	environ := []string{
		"PATH=C:\\bin;C:\\tools\\x=y",
		"GITHUB_MCP_CLIENT_SECRET=s3cr3t",
		"JAVA_HOME=C:\\java",
		"ZCODE_DATA_BASE_DIR=E:\\zcode",
		"=C:=C:\\x",
		"MALFORMED_NO_EQUALS",
		"aws_secret_access_key=leak",
	}
	if got, want := shellBaseEnvFrom(environ, ""), []string{"PATH=C:\\bin;C:\\tools\\x=y", "JAVA_HOME=C:\\java"}; !slices.Equal(got, want) {
		t.Fatalf("不带追加名单：\n得到 %q\n期望 %q", got, want)
	}
	if got, want := shellBaseEnvFrom(environ, " ZCODE_DATA_BASE_DIR ,NVM_SYMLINK , zcode_data_base_dir"),
		[]string{"PATH=C:\\bin;C:\\tools\\x=y", "JAVA_HOME=C:\\java", "ZCODE_DATA_BASE_DIR=E:\\zcode"}; !slices.Equal(got, want) {
		t.Fatalf("带追加名单（重复的、大小写不同的名字只算一个，名单里没有的变量不凭空出现）：\n得到 %q\n期望 %q", got, want)
	}
	// 追加名单救不了密钥形状的名字：那是硬线。
	if got := shellBaseEnvFrom(environ, "GITHUB_MCP_CLIENT_SECRET,aws_secret_access_key"); slices.Contains(got, "GITHUB_MCP_CLIENT_SECRET=s3cr3t") || len(got) != 2 {
		t.Fatalf("追加名单不该放行密钥形状的名字：%q", got)
	}
	// 入参不被改写。
	if len(environ) != 7 || environ[0] != "PATH=C:\\bin;C:\\tools\\x=y" {
		t.Fatalf("入参被改写了：%q", environ)
	}
}

// TestShellBaseEnvReadsProcessEnv：shellBaseEnv 取的是当前进程环境，追加名单读的是 ARTEX_SHELL_ENV_ALLOW。
func TestShellBaseEnvReadsProcessEnv(t *testing.T) {
	t.Setenv("ARTEX_TEST_SHELL_DROPPED", "x")
	t.Setenv("ARTEX_TEST_SHELL_EXTRA", "kept-by-allow-list")
	t.Setenv(shellEnvAllowVar, "ARTEX_TEST_SHELL_EXTRA")
	t.Setenv("PATH", "C:\\only-bin")
	got := shellBaseEnv()
	if !slices.Contains(got, "PATH=C:\\only-bin") {
		t.Fatalf("PATH 没进来：%q", got)
	}
	if !slices.Contains(got, "ARTEX_TEST_SHELL_EXTRA=kept-by-allow-list") {
		t.Fatalf("追加名单里的变量没进来：%q", got)
	}
	if slices.Contains(got, "ARTEX_TEST_SHELL_DROPPED=x") {
		t.Fatalf("名单外的变量进来了：%q", got)
	}
}

// shellEnvScriptedProvider 是一个只调一次 Bash 的假模型：第一次请求调一次 Bash 打印探针命令，之后只回一句话。
// 它记下每次请求收到的完整对话，用例从第二次请求里读第一次的工具结果。
type shellEnvScriptedProvider struct {
	command  string
	requests []string
	turn     int
}

func (p *shellEnvScriptedProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	raw, _ := json.Marshal(req.Messages)
	turn := p.turn + 1
	p.turn, p.requests = turn, append(p.requests, string(raw))
	return func(yield func(llm.StreamEvent, error) bool) {
		if turn > 1 {
			endTurn(yield)
			return
		}
		input, _ := json.Marshal(map[string]string{"command": p.command})
		for _, ev := range []llm.StreamEvent{
			{Type: llm.SEToolUseStart, ToolID: "shellenv-" + strconv.Itoa(turn), ToolName: "Bash"},
			{Type: llm.SEToolInputJSON, Text: string(input)},
			{Type: llm.SEMessageDelta, StopReason: "tool_use"},
		} {
			if !yield(ev, nil) {
				return
			}
		}
	}
}

func (p *shellEnvScriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	acc := llm.NewAccumulator()
	for ev, err := range p.Stream(ctx, req) {
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		acc.Add(ev)
	}
	return acc.Message(), acc.StopReason, acc.Usage, nil
}

// TestWorkerShellStartsFromBaseEnv 走真实 Worker.Execute：假模型让 Bash 打印一个只存在于平台进程环境里的变量
// （名字故意不像密钥——靠的是白名单，不是黑名单），工具结果里它必须是空的，而 PATH 还在、追加名单生效。
func TestWorkerShellStartsFromBaseEnv(t *testing.T) {
	defer profileNetStubAugment(t)()
	t.Setenv("ARTEX_TEST_SHELL_LEAK", "leak-me")
	t.Setenv("ARTEX_TEST_SHELL_EXTRA", "kept-by-allow-list")
	t.Setenv(shellEnvAllowVar, "ARTEX_TEST_SHELL_EXTRA")
	_, ts, expID, intent := profileNetStore(t)
	provider := &shellEnvScriptedProvider{
		command: "echo leak=[$ARTEX_TEST_SHELL_LEAK] extra=[$ARTEX_TEST_SHELL_EXTRA] path_set=[${PATH:+yes}]",
	}
	w := NewWorker(provider, "test-model", t.TempDir(), nil, 0, 3)
	w.SetRunTimeout(30 * time.Second)
	if _, _, err := w.Execute(t.Context(), "worker", expID, nil, ts, intent, nil, nil, nil, nil); err != nil {
		t.Fatalf("worker.Execute: %v", err)
	}
	if len(provider.requests) < 2 {
		t.Fatalf("假模型只收到 %d 次请求，没看到工具结果：%q", len(provider.requests), provider.requests)
	}
	// JSON 里的方括号原样，变量值里的反斜杠会被转义——只比这些不含反斜杠的片段。
	got := provider.requests[1]
	for _, want := range []string{"leak=[]", "extra=[kept-by-allow-list]", "path_set=[yes]"} {
		if !strings.Contains(got, want) {
			t.Fatalf("工具结果里没有 %q：%s", want, got[len(got)-600:])
		}
	}
	if strings.Contains(got, "leak-me") {
		t.Fatalf("平台进程环境里的变量进了执行者的 shell：%s", got[len(got)-600:])
	}
}

// TestShellBaseEnvOfThisProcessHasNoSecretishNames：当前这台机器的真实进程环境过一遍白名单，
// 结果里不许有任何密钥形状的名字——这是上线那条线的现状用例（2026-12-02 实测持久变量里有
// GITHUB_MCP_CLIENT_SECRET）。
func TestShellBaseEnvOfThisProcessHasNoSecretishNames(t *testing.T) {
	t.Setenv(shellEnvAllowVar, "")
	got := shellBaseEnv()
	for _, entry := range got {
		name, _, _ := strings.Cut(entry, "=")
		if secretish(name) {
			t.Fatalf("白名单结果里有密钥形状的名字：%q", name)
		}
	}
	// PATH 还在只是现状记录：极简环境（env -i、容器）里本来就没有 PATH，不该让它红。
	if !slices.ContainsFunc(got, func(entry string) bool { return strings.HasPrefix(strings.ToUpper(entry), "PATH=") }) {
		t.Logf("当前进程环境里没有 PATH，这条现状用例没验到「PATH 还在」：%q", got)
	}
}
