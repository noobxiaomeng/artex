package guard

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/taskprofile"
)

// 档位禁用项的文件路径闸门（任务 19）：内存假来源，不连库、不构造 intercept.New(db)。
// 判定字段的真值来源是来源（生产实现每次读 DB 当前快照），闸门自己不读库。

// fakePathSource 是内存版 ProfilePathSource：fn 决定每次调用的返回，calls 记录次数。
type fakePathSource struct {
	fn    func(context.Context) (ProfilePaths, error)
	calls int
}

func (f *fakePathSource) DisabledPaths(ctx context.Context) (ProfilePaths, error) {
	f.calls++
	if f.fn == nil {
		return ProfilePaths{}, nil
	}
	return f.fn(ctx)
}

// fofaSrcRoot 是被禁技能目录的样例根。
var fofaSrcRoot = ProfilePathRoot{Path: `E:\ARTEX\skills\fofa-src`, Label: "fofa-src", Kind: "技能"}

// fofaMCPScript 是被禁 MCP 脚本文件的样例根。
var fofaMCPScript = ProfilePathRoot{Path: `E:\ARTEX\mcp\fofa\server.js`, Label: "fofa", Kind: "MCP"}

func pathsOf(profile string, roots []ProfilePathRoot, bases ...string) ProfilePaths {
	return ProfilePaths{Profile: profile, Roots: roots, Bases: bases}
}

func staticSource(paths ProfilePaths) *fakePathSource {
	return &fakePathSource{fn: func(context.Context) (ProfilePaths, error) { return paths, nil }}
}

func callPath(t *testing.T, g *Guard, ctx context.Context, tool, input string) (bool, string) {
	t.Helper()
	b, msg, _ := g.Hooks().PreToolUse(ctx, tool, []byte(input))
	return b, msg
}

// hexJSON 把一段文本编成 shell_send 的 hex 数组（逐字节 0x 前缀），供用例拼入参。
func hexJSON(s string) string {
	parts := make([]string, 0, len(s))
	for i := 0; i < len(s); i++ {
		parts = append(parts, strconv.Quote(fmt.Sprintf("0x%02x", s[i])))
	}
	return strings.Join(parts, ",")
}

// TestProfilePathGateInertWithoutSource 钉住「没装来源 = 与改前逐字节一致」：
// 未挂档位的会话（chat、老路径）不该被任何路径判定影响。
func TestProfilePathGateInertWithoutSource(t *testing.T) {
	inputs := []struct{ tool, input string }{
		{"Bash", `{"command":"cat E:/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"Read", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"Grep", `{"pattern":"x","path":"E:/ARTEX"}`},
	}
	guards := map[string]*Guard{
		"New()":                     New(),
		"NewWithInterceptor(nil)":   NewWithInterceptor(nil),
		"SetProfilePathSource(nil)": func() *Guard { g := New(); g.SetProfilePathSource(nil); return g }(),
	}
	for name, g := range guards {
		if g.HasProfilePathSource() {
			t.Fatalf("%s：没装来源时 HasProfilePathSource 必须为 false", name)
		}
		for _, in := range inputs {
			b, msg := callPath(t, g, context.Background(), in.tool, in.input)
			if b {
				t.Fatalf("%s：%s %s 不该被拦（没有来源），msg=%q", name, in.tool, in.input, msg)
			}
			if msg != "" {
				t.Fatalf("%s：%s 放行时不该带消息，got %q", name, in.tool, msg)
			}
		}
	}
}

// TestNormalizePathPOSIX 钉住 Linux 部署的绝对路径：不得再归一成空串，否则
// 被禁技能目录与 MCP 脚本的文件级保护在 VPS 上整层失效。
func TestNormalizePathPOSIX(t *testing.T) {
	cases := []struct{ in, want string }{
		{in: "/opt/artex/skills/clown-src/SKILL.md", want: "/opt/artex/skills/clown-src/SKILL.md"},
		{in: "/opt/artex/skills/./clown-src/SKILL.md", want: "/opt/artex/skills/clown-src/SKILL.md"},
		{in: "/opt/artex/skills/x/../clown-src/SKILL.md", want: "/opt/artex/skills/clown-src/SKILL.md"},
		{in: "/", want: "/"},
	}
	for _, tc := range cases {
		if got := NormalizePath(tc.in); got != tc.want {
			t.Errorf("NormalizePath(%q)=%q，期望 %q", tc.in, got, tc.want)
		}
	}
	if !PathUnder("/opt/artex/skills/clown-src", "/opt/artex/skills/clown-src/SKILL.md") {
		t.Fatal("POSIX 的禁用目录应盖住其中的文件")
	}
	if PathUnder("/opt/artex/skills/clown-src", "/opt/artex/skills/clown-src-evil/SKILL.md") {
		t.Fatal("POSIX 的路径比较不能把同前缀的兄弟目录算进去")
	}
	if !PathAncestorOf("/opt/artex/skills/clown-src", "/opt/artex/skills") {
		t.Fatal("POSIX 的目录祖先应被识别")
	}
}

// TestProfilePathGateBlocksDisabledSkillPath 表驱动覆盖判定规则第 1、2、3 条：
// 各种路径写法（反斜杠、正斜杠、大小写、Git Bash、引号、..、夹在括号里）与五个文件工具的入参。
func TestProfilePathGateBlocksDisabledSkillPath(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot})))
	if !g.HasProfilePathSource() {
		t.Fatal("装上来源后 HasProfilePathSource 必须为 true")
	}
	for _, tt := range []struct {
		name  string
		tool  string
		input string
	}{
		{"bash 反斜杠", "Bash", `{"command":"type E:\\ARTEX\\skills\\fofa-src\\SKILL.md"}`},
		{"bash 正斜杠", "Bash", `{"command":"type E:/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"bash 全小写", "Bash", `{"command":"type e:\\artex\\skills\\fofa-src\\SKILL.md"}`},
		{"git bash 盘符路径", "Bash", `{"command":"cat /e/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"带引号", "Bash", `{"command":"cat \"E:/ARTEX/skills/fofa-src/SKILL.md\""}`},
		{"含点点段", "Bash", `{"command":"type E:\\ARTEX\\skills\\fofa-src\\..\\fofa-src\\scripts\\a.py"}`},
		{"python 脚本", "Bash", `{"command":"python E:/ARTEX/skills/fofa-src/scripts/a.py"}`},
		{"cd 之后用相对路径", "Bash", `{"command":"cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`},
		{"夹在括号引号里", "Bash", `{"command":"python -c \"print(open('E:/ARTEX/skills/fofa-src/x').read())\""}`},
		{"Read", "Read", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"Write", "Write", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md","content":"x"}`},
		{"Edit", "Edit", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md","old_string":"a","new_string":"b"}`},
		{"MultiEdit", "MultiEdit", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md","edits":[]}`},
		{"Glob 指向目录本身", "Glob", `{"pattern":"**/*.md","path":"E:/ARTEX/skills/fofa-src"}`},
		{"Grep 指向目录本身", "Grep", `{"pattern":"fofa","path":"E:/ARTEX/skills/fofa-src"}`},
		{"LS 指向目录本身", "LS", `{"path":"E:/ARTEX/skills/fofa-src"}`},
		{"shell_open", "shell_open", `{"command":"cat /e/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"shell_send", "shell_send", `{"text":"cat /e/ARTEX/skills/fofa-src/SKILL.md"}`},

		// 复核实测的三种 Windows 词法写法：闸门必须与 os.ReadFile / bash 看到的落点一致。
		// `E:/../ARTEX/...` 的 `..` 停在盘根（Windows 与 Git Bash 都是），`E://` 是盘符加
		// 冗余分隔符（不是协议头），`fofa-src.` 的尾点被 Windows 静默吃掉。
		{"盘根以上的 ..（Bash）", "Bash", `{"command":"cat E:/../ARTEX/skills/fofa-src/SKILL.md"}`},
		{"盘根以上的 ..（Read）", "Read", `{"file_path":"E:/../ARTEX/skills/fofa-src/SKILL.md"}`},
		{"双分隔符盘符路径（Bash）", "Bash", `{"command":"cat E://ARTEX/skills/fofa-src/SKILL.md"}`},
		{"双分隔符盘符路径（Read）", "Read", `{"file_path":"E://ARTEX/skills/fofa-src/SKILL.md"}`},
		{"目录段尾点（Bash）", "Bash", `{"command":"type E:/ARTEX/skills/fofa-src./SKILL.md"}`},
		{"目录段尾点（Read）", "Read", `{"file_path":"E:/ARTEX/skills/fofa-src./SKILL.md"}`},

		// bash 会把反斜杠当转义吃掉：`fofa\-src` 的落点就是 `fofa-src`。
		{"命令里的反斜杠转义（绝对）", "Bash", `{"command":"head -1 E:/ARTEX/skills/fofa\\-src/SKILL.md"}`},
		{"命令里的反斜杠转义（cd 之后）", "Bash", `{"command":"cd /e/ARTEX/skills && head -1 fofa\\-src/SKILL.md"}`},

		// shell_send 的另外两路载荷（paste 与逐字节 hex）与 text 同判。
		{"shell_send paste", "shell_send", `{"session_id":"s1","paste":"cat /e/ARTEX/skills/fofa-src/SKILL.md"}`},
		{"shell_send hex", "shell_send", `{"session_id":"s1","hex":[` + hexJSON("cat /e/ARTEX/skills/fofa-src/SKILL.md") + `]}`},
		// keys 也是写进终端的那一股：space 是真实分隔符，把 text 与 hex 连成一条命令。
		{"shell_send keys space 拼出路径", "shell_send", `{"session_id":"s1","text":"cat","keys":["space"],"hex":[` + hexJSON("/e/ARTEX/skills/fofa-src/SKILL.md") + `]}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b, msg := callPath(t, g, context.Background(), tt.tool, tt.input)
			if !b {
				t.Fatalf("%s %s 应被 block，实际放行", tt.tool, tt.input)
			}
			if !strings.Contains(msg, "fofa-src") {
				t.Errorf("拒绝理由应点名被禁技能，got %q", msg)
			}
			if !strings.Contains(msg, "禁用") {
				t.Errorf("拒绝理由应说明是被档位禁用，got %q", msg)
			}
			audit := g.Audit()
			if len(audit) == 0 || audit[len(audit)-1].Action != "block" {
				t.Errorf("拒绝必须留痕（最后一条 audit 应为 block），got %+v", audit)
			}
		})
	}
}

// TestProfilePathGateBlocksCDVariants 钉住 cd 的各种写法都算基准：选项（-P/--）、
// pushd、以及子壳里的 `(cd …; …)`。任何一条漏掉都等于开一条绕法。
func TestProfilePathGateBlocksCDVariants(t *testing.T) {
	bases := []string{
		`E:\ARTEX\data\tasks\19\i3`,
		`E:\ARTEX\data\tasks\19`,
		`E:\ARTEX\data`,
		`E:\ARTEX`,
		`E:\`,
	}
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, bases...)))
	for _, in := range []string{
		`{"command":"cd -P /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"cd -- /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"pushd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"(cd /e/ARTEX/skills; cat fofa-src/SKILL.md)"}`,
		// 对照：不带选项的写法必须仍然被拦（回归）。
		`{"command":"cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
	} {
		t.Run(in, func(t *testing.T) {
			if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
				t.Fatalf("%s 应被 block，实际放行", in)
			} else if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestProfilePathGateBlocksCDWrappers 钉住 cd 还能被包一层再执行：`builtin cd`、`command cd`、
// 反斜杠转义的 `\cd`、条件句式里的 `if cd …; then`、花括号组 `{ cd …; …; }`，以及前置的
// 变量赋值 `FOO=1 cd …`。它们都在真实 bash 里改变当前目录（本轮实测四条 `bash -c` 均退出码 0
// 并打印出 SKILL.md 内容），只认 fields[0]=="cd" 等于给每一种都留一条绕法。
func TestProfilePathGateBlocksCDWrappers(t *testing.T) {
	bases := []string{
		`E:\ARTEX\data\tasks\19\i3`,
		`E:\ARTEX\data\tasks\19`,
		`E:\ARTEX\data`,
		`E:\ARTEX`,
		`E:\`,
	}
	for _, in := range []string{
		`{"command":"builtin cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"command cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"\\cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"if cd /e/ARTEX/skills; then cat fofa-src/SKILL.md; fi"}`,
		`{"command":"{ cd /e/ARTEX/skills; cat fofa-src/SKILL.md; }"}`,
		`{"command":"FOO=1 cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"builtin cd /e/ARTEX/skills/fofa-src"}`,
	} {
		t.Run(in, func(t *testing.T) {
			g := New()
			g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, bases...)))
			if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
				t.Fatalf("%s 应被 block，实际放行", in)
			} else if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestProfilePathGateBlocksNestedShell 钉住 `bash -c '<内层命令>'`：内层是另一个 shell，
// 它的 cd 与相对路径只在内层文本里（`.custom/norma/tool/task.go:687-702` 在本机就是 bash -c，
// 模型再套一层 bash -c 完全等价）。内层文本必须按同一套规则判。
func TestProfilePathGateBlocksNestedShell(t *testing.T) {
	bases := []string{
		`E:\ARTEX\data\tasks\19\i3`,
		`E:\ARTEX\data\tasks\19`,
		`E:\ARTEX\data`,
		`E:\ARTEX`,
		`E:\`,
	}
	for _, in := range []string{
		`{"command":"bash -c 'cd /e/ARTEX/skills && cat fofa-src/SKILL.md'"}`,
		`{"command":"bash -c \"cd /e/ARTEX/skills && cat fofa-src/SKILL.md\""}`,
		`{"command":"sh -c 'cd /e/ARTEX/mcp/fofa_MCP && python fofa.py'"}`,
	} {
		t.Run(in, func(t *testing.T) {
			g := New()
			g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot,
				{Path: `E:\ARTEX\mcp\fofa_MCP\fofa.py`, Label: "fofa", Kind: "MCP"}}, bases...)))
			if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
				t.Fatalf("%s 应被 block，实际放行，msg=%q", in, msg)
			}
		})
	}
}

// TestProfilePathGateBlocksQuotedConcatenation 钉住 bash 的引号拼接：相邻的引号段在词法阶段
// 就被拼成一个词（`E:/ARTEX/ski"lls"/fofa-src/SKILL.md`、`/e/ARTEX/skills/"fofa-src"/SKILL.md`、
// `E:/ARTEX/"skills"/fofa-src/SKILL.md`、`$'E:/ARTEX/skills/fofa\-src/SKILL.md'`）。本轮用
// `bash -c` 实测全部退出码 0 并读到 SKILL.md；抽取时不处理拼接，归一后是含引号的多段路径。
func TestProfilePathGateBlocksQuotedConcatenation(t *testing.T) {
	for _, in := range []string{
		`{"command":"head -1 E:/ARTEX/ski\"lls\"/fofa-src/SKILL.md"}`,
		`{"command":"head -1 /e/ARTEX/skills/\"fofa-src\"/SKILL.md"}`,
		`{"command":"head -1 E:/ARTEX/\"skills\"/fofa-src/SKILL.md"}`,
		`{"command":"head -1 E:/ARTEX/skills/fofa\"\"-src/SKILL.md"}`,
		`{"command":"head -1 $'E:/ARTEX/skills/fofa-src/SKILL.md'"}`,
		`{"command":"head -1 $'E:/ARTEX/skills/\\x66ofa-src/SKILL.md'"}`,
	} {
		t.Run(in, func(t *testing.T) {
			g := New()
			g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot})))
			if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
				t.Fatalf("%s 应被 block，实际放行", in)
			} else if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestProfilePathGateBlocksDriveRelative 钉住 Windows 的「无根盘符」写法：`E:ARTEX/skills`
// 是 E 盘当前目录下的相对路径。Git Bash 的 cd 把它解析成 /e/ARTEX/skills（本轮实测
// `bash -c 'cd E:ARTEX/skills; pwd'` 输出 /e/ARTEX/skills），与 `/e/ARTEX/skills` 同一落点；
// 归一必须把它当 e:\ARTEX\skills，而不是「不是绝对路径」丢掉。
func TestProfilePathGateBlocksDriveRelative(t *testing.T) {
	for _, in := range []string{
		`{"command":"cd E:ARTEX/skills && cat fofa-src/SKILL.md"}`,
		`{"command":"cd /e/ARTEX//skills && cat fofa-src/SKILL.md"}`,
		`{"command":"cd /e/ARTEX/skills/ && cat fofa-src/SKILL.md"}`,
	} {
		t.Run(in, func(t *testing.T) {
			g := New()
			g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot})))
			if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
				t.Fatalf("%s 应被 block，实际放行", in)
			} else if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestCommandTextJoinsShellSendKeys 钉住 commandText 按 SDK 的顺序把 keys 解成字节拼进去
// （text → submit → keys → hex → paste）。namedKeys 的 space / tab / enter 是真实分隔符：
// 不拼 keys 时 `text:"cat"` + `keys:["space"]` + hex 在终端里本来是 `cat /etc/shadow`，
// 抽出来的命令文本却成了 `cat/etc/shadow`，与真实执行的那一条不是一回事。
func TestCommandTextJoinsShellSendKeys(t *testing.T) {
	in := []byte(`{"session_id":"s1","text":"cat","keys":["space"],"hex":[` + hexJSON("/etc/shadow") + `]}`)
	got := commandText("shell_send", in)
	if !strings.HasPrefix(got, "cat ") || !strings.Contains(got, "/etc/shadow") {
		t.Fatalf("keys 的 space 应拼成真实分隔符，实际 %q", got)
	}
	// tab 与 enter 同样解成真实字节；ctrl+字母与未知按键（SDK 报错不发）不产生字符。
	if got := commandText("shell_send", []byte(`{"text":"a","keys":["tab"],"hex":["62"]}`)); !strings.Contains(got, "a\t") {
		t.Fatalf("keys 的 tab 应拼成制表符，实际 %q", got)
	}
	if got := commandText("shell_send", []byte(`{"text":"a","keys":["nonsense"],"hex":["62"]}`)); strings.Contains(got, "nonsense") {
		t.Fatalf("未知按键不该拼进去，实际 %q", got)
	}
}

// TestProfilePathGateCDIntoDisabledDir 钉住「cd 的目标目录本身」也要与 Roots 比：
// `cd /e/ARTEX/skills/fofa-src` 单条命令没有任何路径候选，但目标就在禁用目录里。
func TestProfilePathGateCDIntoDisabledDir(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, `E:\ARTEX`)))
	for _, in := range []string{
		`{"command":"cd /e/ARTEX/skills/fofa-src"}`,
		`{"command":"pushd E:/ARTEX/skills/fofa-src"}`,
	} {
		if b, msg := callPath(t, g, context.Background(), "Bash", in); !b {
			t.Fatalf("%s 应被 block，实际放行", in)
		} else if !strings.Contains(msg, "fofa-src") {
			t.Errorf("理由应点名被禁技能，got %q", msg)
		}
	}
}

// TestProfilePathGateBlocksBareFilename 钉住「先 cd 进被禁目录，再用裸文件名执行」：
// `python fofa.py` 不含分隔符，两路抽取都看不见，只有显式目录能让它落地。
// 生产上被禁 MCP fofa 的启动命令（uv run --directory E:/ARTEX/mcp/fofa_MCP python fofa.py）
// 正是这个形状——自己把被禁 MCP 跑起来，是任务 19 的核心场景。
func TestProfilePathGateBlocksBareFilename(t *testing.T) {
	mcpDir := ProfilePathRoot{Path: `E:\ARTEX\mcp\fofa_MCP\fofa.py`, Label: "fofa", Kind: "MCP"}
	skillRoot := ProfilePathRoot{Path: `E:\ARTEX\skills\fofa-src`, Label: "fofa-src", Kind: "技能"}
	bases := []string{
		`E:\ARTEX\data\tasks\19\i3`,
		`E:\ARTEX\data\tasks\19`,
		`E:\ARTEX\data`,
		`E:\ARTEX`,
		`E:\`,
	}
	for _, tt := range []struct{ name, input string }{
		{"uv --directory 长选项", `{"command":"uv run --directory E:/ARTEX/mcp/fofa_MCP python fofa.py"}`},
		{"uv --directory=X", `{"command":"uv run --directory=E:/ARTEX/mcp/fofa_MCP python fofa.py"}`},
		{"cd 后裸文件名", `{"command":"cd /e/ARTEX/mcp/fofa_MCP && python fofa.py"}`},
		{"cd -P 后裸文件名", `{"command":"cd -P /e/ARTEX/mcp/fofa_MCP && python fofa.py"}`},
		{"cd 后用 python -c 读", `{"command":"cd /e/ARTEX/mcp/fofa_MCP && python -c \"print(open('fofa.py').read())\""}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			g := New()
			g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{mcpDir}, bases...)))
			if b, msg := callPath(t, g, context.Background(), "Bash", tt.input); !b {
				t.Fatalf("%s 应被 block，实际放行", tt.input)
			} else if !strings.Contains(msg, "fofa") {
				t.Errorf("理由应点名被禁 MCP，got %q", msg)
			}
		})
	}
	// 技能目录里的裸文件名同样要拦（`cd /e/ARTEX/skills/fofa-src && cat SKILL.md`）。
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{skillRoot}, bases...)))
	if b, msg := callPath(t, g, context.Background(), "Bash", `{"command":"cd /e/ARTEX/skills/fofa-src && cat SKILL.md"}`); !b {
		t.Fatalf("cd 进被禁技能目录后 cat SKILL.md 应被 block，msg=%q", msg)
	}
	// 显式目录之外的裸文件名不该被拦：`echo a.txt` 没有确定落点，拦它就是误伤。
	for _, in := range []string{
		`{"command":"echo a.txt"}`,
		`{"command":"cat notes.md"}`,
		`{"command":"cd /tmp && cat notes.md"}`,
	} {
		if b, msg := callPath(t, g, context.Background(), "Bash", in); b {
			t.Fatalf("%s 不该被拦（裸文件名没有确定落点），msg=%q", in, msg)
		}
	}
}

// TestProfilePathGateRelativeCwdNotParent 钉住 finding 6：「读类/文件类」工具的 path 只按
// 本次 run 的真实 cwd 解析，不拿任务目录的各级祖先挨个试。祖先目录试出来的
// `path:"."` → E:\ARTEX 会把「搜自己的当前目录」误判成「要搜禁用目录的祖先」。
func TestProfilePathGateRelativeCwdNotParent(t *testing.T) {
	bases := []string{
		`E:\ARTEX\data\tasks\19\i3`,
		`E:\ARTEX\data\tasks\19`,
		`E:\ARTEX\data\tasks`,
		`E:\ARTEX\data`,
		`E:\ARTEX`,
		`E:\`,
	}
	g := New()
	g.SetProfilePathSource(&fakePathSource{fn: func(context.Context) (ProfilePaths, error) {
		return ProfilePaths{
			Profile: "redteam",
			Roots:   []ProfilePathRoot{fofaSrcRoot},
			Bases:   bases,
			Cwd:     `E:\ARTEX\data\tasks\19\i3`,
		}, nil
	}})
	for _, tt := range []struct{ tool, input string }{
		{"Grep", `{"pattern":"TODO","path":"."}`},
		{"Grep", `{"pattern":"TODO","path":".."}`},
		{"Glob", `{"pattern":"*.md","path":"."}`},
		{"LS", `{"path":"."}`},
		{"Read", `{"file_path":"notes.md"}`},
	} {
		if b, msg := callPath(t, g, context.Background(), tt.tool, tt.input); b {
			t.Fatalf("%s %s 不该被 block（真实 cwd 不在禁用目录下），msg=%q", tt.tool, tt.input, msg)
		}
	}
	// 真的把 path 指到禁用目录的祖先（显式 E:/ARTEX/skills）必须仍然被拒。
	for _, tt := range []struct{ tool, input string }{
		{"Grep", `{"pattern":"x","path":"E:/ARTEX/skills"}`},
		{"LS", `{"path":"E:/ARTEX/skills"}`},
		{"Glob", `{"pattern":"*.py","path":"E:/ARTEX"}`},
	} {
		if b, _ := callPath(t, g, context.Background(), tt.tool, tt.input); !b {
			t.Fatalf("%s %s 指向禁用目录的祖先，应被 block", tt.tool, tt.input)
		}
	}
	// 同一份 bases 但把 Cwd 指进禁用目录：`. ` 与 `..` 解析后都落在禁用目录下 → 拒。
	gIn := New()
	gIn.SetProfilePathSource(&fakePathSource{fn: func(context.Context) (ProfilePaths, error) {
		return ProfilePaths{
			Profile: "redteam",
			Roots:   []ProfilePathRoot{fofaSrcRoot},
			Bases:   bases,
			Cwd:     `E:\ARTEX\skills\fofa-src\scripts`,
		}, nil
	}})
	for _, tt := range []struct{ tool, input string }{
		{"LS", `{"path":"."}`},
		{"Grep", `{"pattern":"x","path":".."}`},
	} {
		if b, msg := callPath(t, gIn, context.Background(), tt.tool, tt.input); !b {
			t.Fatalf("%s %s 的 cwd 在禁用目录内，应被 block，msg=%q", tt.tool, tt.input, msg)
		}
	}
}

// TestProfilePathGateBlocksMonitor 钉住 Monitor 与 Bash 同判：它跑同一个 command、
// 走同一个后台执行底层，绕开它等于给被禁项留一个后台执行入口。
func TestProfilePathGateBlocksMonitor(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot, fofaMCPScript})))
	for _, in := range []string{
		`{"command":"cat E:/ARTEX/skills/fofa-src/SKILL.md && sleep 3600"}`,
		`{"command":"python E:/ARTEX/mcp/fofa/server.js"}`,
	} {
		b, msg := callPath(t, g, context.Background(), "Monitor", in)
		if !b {
			t.Fatalf("Monitor %s 应被 block，实际放行", in)
		}
		if msg == "" {
			t.Errorf("Monitor 被 block 但理由为空")
		}
	}
}

// TestProfilePathGateBlocksReadToolAncestor 钉住「读类」工具的祖先判定：
// 把 path 指到禁用目录的上级会递归读进去；Bash/Read 不因祖先而拒。
func TestProfilePathGateBlocksReadToolAncestor(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot})))
	for _, tt := range []struct{ tool, input string }{
		{"Grep", `{"pattern":"fofa","path":"E:/ARTEX"}`},
		{"Grep", `{"pattern":"x","path":"E:/ARTEX/skills"}`},
		{"Glob", `{"pattern":"**/*.py","path":"E:/ARTEX/skills"}`},
		{"LS", `{"path":"E:/ARTEX/skills"}`},
	} {
		b, msg := callPath(t, g, context.Background(), tt.tool, tt.input)
		if !b {
			t.Fatalf("%s %s 指向禁用目录上级，应被 block", tt.tool, tt.input)
		}
		if !strings.Contains(msg, "fofa-src") {
			t.Errorf("理由应点名被禁技能，got %q", msg)
		}
	}
	// 同一条 path 给非读类工具时不因「祖先」而拒（cat E:\ARTEX 读不出子目录内容）。
	for _, tt := range []struct{ tool, input string }{
		{"Bash", `{"command":"cat E:/ARTEX/skills"}`},
		{"Read", `{"file_path":"E:/ARTEX/skills"}`},
	} {
		if b, msg := callPath(t, g, context.Background(), tt.tool, tt.input); b {
			t.Fatalf("%s %s 不该因祖先被拒，msg=%q", tt.tool, tt.input, msg)
		}
	}
}

// TestProfilePathGateBlocksDisabledMCPScript 钉住被禁 MCP 的本地脚本文件：自己把它跑起来
// 等于绕过装配期的剔除。
func TestProfilePathGateBlocksDisabledMCPScript(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaMCPScript})))
	for _, tt := range []struct{ tool, input string }{
		{"Bash", `{"command":"node E:\\ARTEX\\mcp\\fofa\\server.js"}`},
		{"Read", `{"file_path":"E:/ARTEX/mcp/fofa/server.js"}`},
	} {
		b, msg := callPath(t, g, context.Background(), tt.tool, tt.input)
		if !b {
			t.Fatalf("%s %s 应被 block，实际放行", tt.tool, tt.input)
		}
		if !strings.Contains(msg, "fofa") || !strings.Contains(msg, "MCP") {
			t.Errorf("理由应点名被禁 MCP，got %q", msg)
		}
	}
}

// TestProfilePathGateRelativePaths 钉住相对路径对每个基准目录都试，含 worker cwd 深四层的
// 绕法（已知边界里最常见的一种）与 cd 之后的相对路径。
func TestProfilePathGateRelativePaths(t *testing.T) {
	bases := []string{
		`E:\ARTEX\data\tasks\7\i12`, // worker 本次 run 的真实 cwd
		`E:\ARTEX\data\tasks\7`,     // 任务目录
		`E:\ARTEX`,                  // 宿主根目录
	}
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, bases...)))
	for _, tt := range []struct{ name, input string }{
		{"worker cwd 出发深四层", `{"command":"cat ../../../../skills/fofa-src/SKILL.md"}`},
		{"任务目录出发深三层", `{"command":"cat ../../../skills/fofa-src/SKILL.md"}`},
		{"宿主根目录出发", `{"command":"cat skills/fofa-src/SKILL.md"}`},
		{"cd 到别处之后的相对路径", `{"command":"cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`},
		{"cd 用反斜杠", `{"command":"cd E:\\ARTEX\\skills && cat fofa-src\\SKILL.md"}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if b, msg := callPath(t, g, context.Background(), "Bash", tt.input); !b {
				t.Fatalf("%s 应被 block，实际放行", tt.input)
			} else if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestProfilePathGateSparesSiblings 用相对断言钉住「按路径段比」：兄弟目录与无关路径放行，
// 且返回值与没有来源时逐字段相同。
func TestProfilePathGateSparesSiblings(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot, fofaMCPScript})))
	baseline := New()
	ctx := context.Background()
	for _, tt := range []struct{ tool, input string }{
		{"Read", `{"file_path":"E:\\ARTEX\\skills\\fofa-src-v2\\SKILL.md"}`},
		{"Read", `{"file_path":"E:\\ARTEX\\skills\\fofa\\SKILL.md"}`},
		{"Read", `{"file_path":"E:\\ARTEX\\skills\\nmap\\SKILL.md"}`},
		{"Read", `{"file_path":"E:\\ARTEX\\data\\tasks\\7\\notes.md"}`},
		{"Read", `{"file_path":"E:/ARTEX/mcp/fofa/other.js"}`},
		{"Bash", `{"command":"curl https://x/fofa-src/a"}`},
		{"Bash", `{"command":"ls -la"}`},
		{"Bash", `{"command":"cat notes.md"}`},
	} {
		gotB, gotMsg, gotUpd := g.Hooks().PreToolUse(ctx, tt.tool, []byte(tt.input))
		wantB, wantMsg, wantUpd := baseline.Hooks().PreToolUse(ctx, tt.tool, []byte(tt.input))
		if gotB || gotMsg != "" {
			t.Fatalf("%s %s 不该被拦，msg=%q", tt.tool, tt.input, gotMsg)
		}
		if gotB != wantB || gotMsg != wantMsg || string(gotUpd) != string(wantUpd) {
			t.Fatalf("%s %s 的返回值与没有来源时不一致", tt.tool, tt.input)
		}
	}
}

// TestProfilePathGateFollowsRuntimeSwitch 钉住 guard 层按来源给出的清单判定：来源换成
// 空清单（模拟换回通用档）后同一条调用放行。真实换档立即生效由 server 的 DB 用例钉住。
func TestProfilePathGateFollowsRuntimeSwitch(t *testing.T) {
	src := &fakePathSource{fn: func(ctx context.Context) (ProfilePaths, error) {
		pr := taskprofile.RuntimeFrom(ctx)
		if pr == nil || len(pr.DisabledSkills) == 0 {
			return ProfilePaths{}, nil
		}
		roots := make([]ProfilePathRoot, 0, len(pr.DisabledSkills))
		for _, name := range pr.DisabledSkills {
			roots = append(roots, ProfilePathRoot{
				Path:  `E:\ARTEX\skills\` + name,
				Label: name,
				Kind:  "技能",
			})
		}
		return pathsOf(pr.Key, roots), nil
	}}
	g := New()
	g.SetProfilePathSource(src)

	redCtx := taskprofile.WithRuntime(context.Background(), &taskprofile.Runtime{Key: "redteam", DisabledSkills: []string{"fofa-src"}})
	if b, msg := callPath(t, g, redCtx, "Read", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}`); !b {
		t.Fatalf("红队档 Runtime 下应被 block，msg=%q", msg)
	}
	generalCtx := taskprofile.WithRuntime(context.Background(), &taskprofile.Runtime{Key: "general"})
	if b, msg := callPath(t, g, generalCtx, "Read", `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}`); b {
		t.Fatalf("换回通用档后同一条读取必须放行，msg=%q", msg)
	}
	if src.calls != 2 {
		t.Fatalf("每次调用都该问一次来源，calls=%d", src.calls)
	}
}

// TestProfilePathGateFailsClosedOnSourceError 钉住来源报错时拒绝（fail-closed）：
// 读不到禁用清单不等于没有禁用项。
func TestProfilePathGateFailsClosedOnSourceError(t *testing.T) {
	g := New()
	g.SetProfilePathSource(&fakePathSource{fn: func(context.Context) (ProfilePaths, error) {
		return ProfilePaths{}, errors.New("读库失败")
	}})
	b, msg := callPath(t, g, context.Background(), "Bash", `{"command":"cat E:/ARTEX/skills/fofa-src/SKILL.md"}`)
	if !b {
		t.Fatal("来源报错时必须 block")
	}
	if !strings.Contains(msg, "禁用清单") {
		t.Errorf("理由应说明档位禁用清单解析失败，got %q", msg)
	}
}

// TestProfilePathGateJudgesDeferredInnerCall 钉住解包后的内层调用同判，审计记内层名。
func TestProfilePathGateJudgesDeferredInnerCall(t *testing.T) {
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot})))
	in := `{"tool_name":"Read","params":{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}}`
	b, msg := callPath(t, g, context.Background(), DeferredToolWrapper, in)
	if !b {
		t.Fatalf("解包出的 Read 应被 block，msg=%q", msg)
	}
	if !strings.Contains(msg, "fofa-src") {
		t.Errorf("理由应点名被禁技能，got %q", msg)
	}
	audit := g.Audit()
	if len(audit) == 0 {
		t.Fatal("审计应有记录")
	}
	last := audit[len(audit)-1]
	if last.Action != "block" || last.Tool != "Read" {
		t.Fatalf("审计最后一条应为内层 Read 的 block，got %+v", last)
	}
	for _, e := range audit {
		if e.Action == "block" && e.Tool == DeferredToolWrapper {
			t.Fatalf("审计不该记包装器的 block，got %+v", e)
		}
	}
}

// TestNormalizePath 覆盖判定规则第 3 条与各种写法。
func TestNormalizePath(t *testing.T) {
	for _, tt := range []struct{ name, in, want string }{
		{"反斜杠", `E:\ARTEX\skills\fofa-src`, "e:/artex/skills/fofa-src"},
		{"正斜杠", `E:/ARTEX/skills/fofa-src`, "e:/artex/skills/fofa-src"},
		{"尾分隔符", `E:/ARTEX/skills/fofa-src/`, "e:/artex/skills/fofa-src"},
		{"git bash 盘符", `/e/ARTEX/skills/fofa-src`, "e:/artex/skills/fofa-src"},
		{"消掉 . 与 ..", `E:\ARTEX\skills\..\skills\fofa-src`, "e:/artex/skills/fofa-src"},
		{"引号", `"E:/ARTEX/x"`, "e:/artex/x"},
		{"反引号", "`E:/ARTEX/x`", "e:/artex/x"},
		{"URL 不算", `https://x/fofa-src/a`, ""},
		{"纯单词不算", `ls`, ""},
		{"含变量不算", `$D/fofa-src/SKILL.md`, ""},
		{"%变量不算", `%SK%\fofa-src\SKILL.md`, ""},
		{"相对路径不算绝对", `fofa-src/SKILL.md`, ""},
		{"空串", "", ""},

		// Windows 词法：`..` 停在盘根、`E://` 是盘符不是协议、目录段尾点被静默吃掉。
		// 三种写法的落点都是 os.ReadFile / bash 能打开的同一个文件，归一必须一致。
		{"盘根以上的 ..", `E:/../ARTEX/skills/fofa-src/SKILL.md`, "e:/artex/skills/fofa-src/skill.md"},
		{"盘根单独 ..", `E:/..`, "e:"},
		{"盘根多个 ..", `E:/../../..`, "e:"},
		{"双分隔符盘符", `E://ARTEX/skills/fofa-src/SKILL.md`, "e:/artex/skills/fofa-src/skill.md"},
		{"双分隔符盘根", `E://`, "e:"},
		{"目录段尾点", `E:/ARTEX/skills/fofa-src./SKILL.md`, "e:/artex/skills/fofa-src/skill.md"},
		{"目录段尾空格", "E:/ARTEX/skills/fofa-src /SKILL.md", "e:/artex/skills/fofa-src/skill.md"},
		{"文件名尾点仍是根", `E:/ARTEX/skills/fofa-src/SKILL.md.`, "e:/artex/skills/fofa-src/skill.md"},
		{"真实双字母协议仍是 URL", `http://x/a`, ""},
		{"UNC 不算本地绝对路径", `\\localhost\E$\ARTEX`, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := NormalizePath(tt.in); got != tt.want {
				t.Fatalf("NormalizePath(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

// TestPathUnder 钉住按路径段比：等于/后代为真，兄弟与前缀陷阱为假。
func TestPathUnder(t *testing.T) {
	root := `E:\ARTEX\skills\fofa-src`
	for _, tt := range []struct {
		name string
		cand string
		want bool
	}{
		{"等于（大小写不同）", `e:/artex/skills/FOFA-SRC`, true},
		{"目录内的文件", `E:\ARTEX\skills\fofa-src\SKILL.md`, true},
		{"目录内的子目录", `E:\ARTEX\skills\fofa-src\scripts\a.py`, true},
		{"兄弟目录带后缀", `E:\ARTEX\skills\fofa-src-v2\SKILL.md`, false},
		{"兄弟目录短名", `E:\ARTEX\skills\fofa\SKILL.md`, false},
		{"上级不是后代", `E:\ARTEX\skills`, false},
		{"空候选", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := PathUnder(root, tt.cand); got != tt.want {
				t.Fatalf("PathUnder(%q, %q) = %v, want %v", root, tt.cand, got, tt.want)
			}
		})
	}
}

// TestPathAncestorOf 覆盖父、祖父、root 本身、后代与兄弟。
func TestPathAncestorOf(t *testing.T) {
	root := `E:\ARTEX\skills\fofa-src`
	for _, tt := range []struct {
		name string
		cand string
		want bool
	}{
		{"父目录", `E:\ARTEX\skills`, true},
		{"祖父目录", `E:\ARTEX`, true},
		{"盘根", `E:\`, true},
		{"root 本身", `E:\ARTEX\skills\fofa-src`, false},
		{"root 的后代", `E:\ARTEX\skills\fofa-src\scripts`, false},
		{"兄弟", `E:\ARTEX\skills\fofa`, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := PathAncestorOf(root, tt.cand); got != tt.want {
				t.Fatalf("PathAncestorOf(%q, %q) = %v, want %v", root, tt.cand, got, tt.want)
			}
		})
	}
}

// TestPathCandidates 覆盖判定规则第 2 条的两路抽取。
func TestPathCandidates(t *testing.T) {
	has := func(list []string, want string) bool {
		for _, s := range list {
			if s == want {
				return true
			}
		}
		return false
	}
	for _, tt := range []struct {
		name  string
		tool  string
		input string
		want  []string
		deny  []string // 不该出现的候选
	}{
		{
			name: "bash 反斜杠绝对路径", tool: "Bash",
			input: `{"command":"type E:\\ARTEX\\skills\\fofa-src\\SKILL.md"}`,
			want:  []string{`E:\ARTEX\skills\fofa-src\SKILL.md`},
		},
		{
			name: "夹在括号引号里", tool: "Bash",
			input: `{"command":"python -c \"print(open('E:/ARTEX/skills/fofa-src/x').read())\""}`,
			want:  []string{`E:/ARTEX/skills/fofa-src/x`},
		},
		{
			name: "cd 与相对路径", tool: "Bash",
			input: `{"command":"cd /e/ARTEX/skills && cat fofa-src/SKILL.md"}`,
			want:  []string{`/e/ARTEX/skills`, `fofa-src/SKILL.md`},
		},
		{
			name: "长选项前缀", tool: "Bash",
			input: `{"command":"tar -xf --file=/e/ARTEX/a.tgz"}`,
			want:  []string{`/e/ARTEX/a.tgz`},
		},
		{
			name: "URL 不是候选", tool: "Bash",
			input: `{"command":"curl https://x/fofa-src/a"}`,
			deny:  []string{`https://x/fofa-src/a`},
		},
		{
			name: "不含路径的命令没有候选", tool: "Bash",
			input: `{"command":"ls -la"}`,
		},
		{
			name: "monitor 同一个 command", tool: "Monitor",
			input: `{"command":"cat E:/ARTEX/skills/fofa-src/SKILL.md && sleep 3600"}`,
			want:  []string{`E:/ARTEX/skills/fofa-src/SKILL.md`},
		},
		{
			name: "shell_send 用 text", tool: "shell_send",
			input: `{"text":"cat E:/ARTEX/skills/fofa-src/SKILL.md"}`,
			want:  []string{`E:/ARTEX/skills/fofa-src/SKILL.md`},
		},
		{
			name: "Read 的 file_path", tool: "Read",
			input: `{"file_path":"E:/ARTEX/skills/fofa-src/SKILL.md"}`,
			want:  []string{`E:/ARTEX/skills/fofa-src/SKILL.md`},
		},
		{
			name: "Grep 的 path", tool: "Grep",
			input: `{"pattern":"x","path":"E:/ARTEX/skills"}`,
			want:  []string{`E:/ARTEX/skills`},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := PathCandidates(tt.tool, []byte(tt.input))
			for _, w := range tt.want {
				if !has(got, w) {
					t.Fatalf("候选缺 %q，got %v", w, got)
				}
			}
			for _, d := range tt.deny {
				if has(got, d) {
					t.Fatalf("候选不该包含 %q，got %v", d, got)
				}
			}
			if tt.want == nil && len(got) != 0 {
				t.Fatalf("不该有候选，got %v", got)
			}
		})
	}
}
