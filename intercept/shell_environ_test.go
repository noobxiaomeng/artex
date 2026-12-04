package intercept

import (
	"strings"
	"testing"

	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/syntax"
)

// TestShellEnvironKeepsCase 静态展开用的变量表必须区分大小写。库自带的 expand.ListEnviron 在
// Windows 上会把变量名全部转成大写（它模拟系统环境变量），而 bash 的变量名区分大小写：
// 循环变量 p 变成 P 之后，`for p in 80 443; do bash -c "echo $p"; done` 的内联命令就展开不出来，
// 静态脚本审查退化成「不确定」（上游用例 TestInlineShellCaptureCombinations 的循环各条在本机全挂）。
func TestShellEnvironKeepsCase(t *testing.T) {
	env := shellEnvironOf("p=80", "Port=443", "bad", "=x")
	if v := env.Get("p"); !v.IsSet() || v.Str != "80" {
		t.Fatalf("p = %+v，want 80", v)
	}
	if v := env.Get("Port"); !v.IsSet() || v.Str != "443" {
		t.Fatalf("Port = %+v，want 443", v)
	}
	if env.Get("P").IsSet() || env.Get("PORT").IsSet() {
		t.Fatalf("变量名不该被改大小写：P=%+v PORT=%+v", env.Get("P"), env.Get("PORT"))
	}
	n := 0
	env.Each(func(name string, vr expand.Variable) bool { n++; return true })
	if n != 2 {
		t.Fatalf("Each 应遍历 2 个变量，got %d", n)
	}

	// 端到端：双引号里的循环变量按值展开成一条命令。
	tree, err := syntax.NewParser().Parse(strings.NewReader(`sh -c "echo ${p}"`), "review")
	if err != nil {
		t.Fatal(err)
	}
	var arg *syntax.Word
	syntax.Walk(tree, func(node syntax.Node) bool {
		if c, ok := node.(*syntax.CallExpr); ok {
			arg = c.Args[2]
		}
		return true
	})
	fields, err := expand.Fields(&expand.Config{Env: shellEnvironOf("p=80"), NoUnset: true}, arg)
	if err != nil || len(fields) != 1 || fields[0] != "echo 80" {
		t.Fatalf("展开结果 fields=%q err=%v，want [\"echo 80\"]", fields, err)
	}
}
