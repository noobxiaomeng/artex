// Package skillcheck 用 Go 测试把 skills/ 下几个参考脚本的判定逻辑钉住：
// 这些脚本是随版本带出的技能模板，跑起来要 python。核心正则**从脚本源码里读出来**再编译
// （不是测试里另抄一份），这样把脚本的正则改回去用例就会红。用例不连网、不碰数据库。
package skillcheck

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// repoSkillsDir 返回副本里的 skills/ 目录——从本测试文件往上两级（scripts/skillcheck -> scripts -> 根）。
func repoSkillsDir(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(root, "skills")
}

// pyRegexLiteral 从 python 源码里取出 funcName 函数体内的第 nth 个 r"..." / r'...' 字面量。
// 返回的内容已经做过 \" -> " 归一（python 的 raw 串里 \" 在正则语义上就是一个引号）。
// 取不到就 t.Fatal——脚本把正则删了/换了形状，用例必须立刻发现。
func pyRegexLiteral(t *testing.T, src, funcName string, nth int) string {
	t.Helper()
	lines := strings.Split(src, "\n")
	start := -1
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "def "+funcName+"(") {
			start = i
			break
		}
	}
	if start < 0 {
		t.Fatalf("脚本里找不到函数 %s", funcName)
	}
	found := 0
	for _, ln := range lines[start+1:] {
		if strings.HasPrefix(ln, "def ") || strings.HasPrefix(ln, "class ") {
			break // 函数结束
		}
		for _, q := range []string{"r\"", "r'"} {
			i := strings.Index(ln, q)
			if i < 0 {
				continue
			}
			quote := string(q[1])
			body := ln[i+len(q):]
			j := strings.LastIndex(body, quote)
			if j < 0 {
				continue
			}
			found++
			if found == nth {
				return strings.ReplaceAll(body[:j], `\"`, `"`)
			}
		}
	}
	t.Fatalf("%s 里找不到第 %d 个正则字面量", funcName, nth)
	return ""
}

// scanHardcodedGroup6Re 从 scan_hardcoded.py 里取出 group6_assets 的正则并编译。
func scanHardcodedGroup6Re(t *testing.T) *regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoSkillsDir(t), "web-fingerprint-fofa", "scan_hardcoded.py"))
	if err != nil {
		t.Fatal(err)
	}
	pat := pyRegexLiteral(t, string(raw), "group6_assets", 1)
	re, err := regexp.Compile(pat)
	if err != nil {
		t.Fatalf("group6 正则编译失败（%v）：%s", err, pat)
	}
	return re
}

// TestScanHardcodedGroup6CoversRelativeAssets 钉住 group6_assets 不再只认根相对路径：
// ./assets/x.js、assets/x.js、./jsmap/x.js、favicon.ico 这类相对资源必须扫出，https 主机不能误吞。
func TestScanHardcodedGroup6CoversRelativeAssets(t *testing.T) {
	re := scanHardcodedGroup6Re(t)
	html := `<html><head>
<link href="/static/app.js">
<link href="./assets/pinyin/pinyin_dict_withtone.js">
<script src="assets/c3/d3.v3.min.js"></script>
<script src="./jsmap/jsmd5.js"></script>
<link rel="icon" href="favicon.ico">
<script src="assets/proj4/proj4.js"></script>
<script src="jsmap2.5/xspreadsheet.js"></script>
<script src="https://cdn.example.com/lib.js"></script>
</head></html>`
	got := map[string]bool{}
	for _, m := range re.FindAllStringSubmatch(html, -1) {
		got[m[1]] = true
	}
	want := []string{
		"/static/app.js",
		"./assets/pinyin/pinyin_dict_withtone.js",
		"assets/c3/d3.v3.min.js",
		"./jsmap/jsmd5.js",
		"favicon.ico",
		"assets/proj4/proj4.js",
		"jsmap2.5/xspreadsheet.js",
	}
	for _, w := range want {
		if !got[w] {
			t.Fatalf("group6 漏掉了相对资源 %q（实际命中 %v）", w, keysOf(got))
		}
	}
	// https 绝对 URL 不能出现在结果里（前面的 :  已把它排除）。
	for g := range got {
		if strings.HasPrefix(g, "https") || strings.Contains(g, "://") {
			t.Fatalf("group6 误吞了绝对 URL：%q", g)
		}
	}
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
