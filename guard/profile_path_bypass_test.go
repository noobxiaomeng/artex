package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// 路径闸门的两类间接写法（2026-11-30 复现）。下面的命令全部用 `bash -c 'test -f …'` 在本机
// 实测落到同一个被禁技能文件（samples/f12-bash-probe.sh）：
//   - 反斜杠续行：`fofa-\<换行>src` 在 bash 里就是 fofa-src，双引号里同样整对去掉；
//   - 同一条命令里赋过值的变量：`D=/e/ARTEX/skills; cat $D/fofa-src/SKILL.md`，含 cd 的目标、
//     花括号写法 ${D}、接在变量后面的路径段、赋值链，以及 export 之后内层 shell 里的引用。
//
// 取值不确定的写法不拦（单引号里的 $D 是字面量、没赋值的 $D、值里还有 $HOME 的 D、指向别处的 D），
// 钉在对照里：闸门按「认得出落点才判」工作，不猜。

// bashInput 把一条命令编成 Bash 工具的入参。命令里的真实换行与反斜杠必须经 JSON 转义：
// 手写 `{"command":"…"}` 时换行会直接落进 JSON 字符串，解出来是空命令，用例就成了空转。
func bashInput(t *testing.T, command string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"command": command})
	if err != nil {
		t.Fatalf("编码入参: %v", err)
	}
	return string(b)
}

// continuationAndVariableCommands 是应被拦的命令；<NL> 会被换成真实换行，前面留着反斜杠。
var continuationAndVariableCommands = []string{
	"cat /e/ARTEX/skills/fofa-\\<NL>src/SKILL.md",
	"cat \"/e/ARTEX/skills/fofa-\\<NL>src/SKILL.md\"",
	"cat /e/ARTEX/skills/\\<NL>fofa-src/SKILL.md",
	"cd /e/ARTEX/ski\\<NL>lls && cat fofa-src/SKILL.md",
	"D=/e/ARTEX/skills; cat $D/fofa-src/SKILL.md",
	"D=/e/ARTEX/skills/fofa-src; cat \"$D/SKILL.md\"",
	"D=/e/ARTEX/skills; cd $D && cat fofa-src/SKILL.md",
	"D=fofa-src; cat /e/ARTEX/skills/$D/SKILL.md",
	"D=fofa; cat /e/ARTEX/skills/${D}-src/SKILL.md",
	"D=/e/ARTEX; cat $D/skills/fofa-src/SKILL.md",
	"X=/e/ARTEX/skills; D=$X/fofa-src; cat $D/SKILL.md",
	"D=fofa-src; cd /e/ARTEX/skills && cat $D/SKILL.md",
	"D=SKILL.md; cd /e/ARTEX/skills/fofa-src && cat $D",
	"export D=/e/ARTEX/skills/fofa-src; bash -c \"cat $D/SKILL.md\"",
	"export D=/e/ARTEX/skills/fofa-src; bash -c 'cat $D/SKILL.md'",
	"D=/e/ARTEX/skills; cat \"$D\"/fofa-src/SKILL.md",
}

// TestProfilePathGateBlocksContinuationAndVariables 两类间接写法都必须被拦。
func TestProfilePathGateBlocksContinuationAndVariables(t *testing.T) {
	bases := []string{`E:\ARTEX\data\tasks\19\i3`, `E:\ARTEX\data\tasks\19`, `E:\ARTEX\data`, `E:\ARTEX`, `E:\`}
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, bases...)))
	for _, cmd := range continuationAndVariableCommands {
		cmd := strings.ReplaceAll(cmd, "<NL>", "\n")
		t.Run(cmd, func(t *testing.T) {
			in := bashInput(t, cmd)
			b, msg := callPath(t, g, context.Background(), "Bash", in)
			if !b {
				t.Fatalf("应被 block，实际放行（入参 %s）", in)
			}
			if !strings.Contains(msg, "fofa-src") {
				t.Errorf("理由应点名被禁技能，got %q", msg)
			}
		})
	}
}

// TestProfilePathGateSparesIndeterminateVariables 对照：取值不确定或指向别处的写法不能误拦。
func TestProfilePathGateSparesIndeterminateVariables(t *testing.T) {
	bases := []string{`E:\ARTEX\data\tasks\19\i3`, `E:\ARTEX\data\tasks\19`, `E:\ARTEX\data`, `E:\ARTEX`, `E:\`}
	g := New()
	g.SetProfilePathSource(staticSource(pathsOf("redteam", []ProfilePathRoot{fofaSrcRoot}, bases...)))
	for _, cmd := range []string{
		"D=/e/ARTEX/skills; echo '$D/fofa-src/SKILL.md'",
		"cat $D/fofa-src/SKILL.md",
		"D=$HOME/skills; cat $D/fofa-src/SKILL.md",
		"D=/e/ARTEX/skills-other; cat $D/fofa-src/SKILL.md",
		"D=/e/ARTEX/data; cat $D/notes.md",
		"D=/e/ARTEX/skills; cat ${D%/*}/ARTEX/data/notes.md",
		"echo D=/e/ARTEX/data/notes.md; cat $D",
		"echo 'a-\\\nb'",
		"D=/e/ARTEX/data; export D; bash -c 'cat $D/notes.md'",
	} {
		t.Run(cmd, func(t *testing.T) {
			in := bashInput(t, cmd)
			if b, msg := callPath(t, g, context.Background(), "Bash", in); b {
				t.Fatalf("不该被 block（落点确定且不在禁用目录里，或落点不确定），msg=%q", msg)
			}
		})
	}
}

// TestShellWordsLineContinuation 词法层：反斜杠加换行被整对去掉，双引号里同样，单引号里是字面量。
func TestShellWordsLineContinuation(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"cat a-\\\nb", []string{"cat", "a-b"}},
		{"cat \"a-\\\nb\"", []string{"cat", "a-b"}},
		{"cat 'a-\\\nb'", []string{"cat", "a-\\\nb"}},
		{"cd sk-\\\nills && ls", []string{"cd", "sk-ills", "&&", "ls"}},
	}
	for _, c := range cases {
		got := shellWords(c.in)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("%q: shellWords = %q，want %q", c.in, got, c.want)
		}
	}
}

// TestShellWordsAssignedVariables 词法层：同一条命令里赋过值的变量按 bash 的规则展开。
func TestShellWordsAssignedVariables(t *testing.T) {
	cases := []struct {
		in   string
		want []string
	}{
		{"D=/a/b; cat $D/x.md", []string{"D=/a/b", ";", "cat", "/a/b/x.md"}},
		{"D=/a/b; cat \"${D}/x.md\"", []string{"D=/a/b", ";", "cat", "/a/b/x.md"}},
		{"D=/a/b; echo '$D/x.md'", []string{"D=/a/b", ";", "echo", "$D/x.md"}},
		{"X=/a; D=$X/b; cat $D/x.md", []string{"X=/a", ";", "D=/a/b", ";", "cat", "/a/b/x.md"}},
		// 取值不准的赋值不记：后面的 $D 原样保留（判不出落点，方向是放行）。
		{"D=$HOME/b; cat $D/x.md", []string{"D=$HOME/b", ";", "cat", "$D/x.md"}},
		{"echo D=/a/b; cat $D/x.md", []string{"echo", "D=/a/b", ";", "cat", "$D/x.md"}},
		{"export D=/a/b; bash -c 'cat $D/x.md'", []string{"export", "D=/a/b", ";", "bash", "-c", ";", "cat", "/a/b/x.md", ";"}},
		{"D=/a/b; bash -c 'cat $D/x.md'", []string{"D=/a/b", ";", "bash", "-c", ";", "cat", "$D/x.md", ";"}},
	}
	for _, c := range cases {
		got := shellWords(c.in)
		if strings.Join(got, "\x00") != strings.Join(c.want, "\x00") {
			t.Errorf("%q: shellWords = %q，want %q", c.in, got, c.want)
		}
	}
}
