package report

import (
	"reflect"
	"strings"
	"testing"
)

func TestSplitSections(t *testing.T) {
	md := "# 某某平台越权访问漏洞报告\n\n" +
		"## 概述\n一句话概述。\n\n" +
		"## 影响与危害\n危害很大。\n\n**严重等级**：高\n\n" +
		"## 复现步骤\n\n### 步骤 1：准备\n\n```bash\n## 这行在代码块里，不是标题\ncurl -s https://a.test/\n```\n\n### 步骤 2：利用\n\n" +
		"## 证据\n\n```\nHTTP/1.1 200 OK\n```\n\n" +
		"## 修复建议\n\n1. 升级到最新版本\n2. 加权限校验\n"
	s := SplitSections(md)
	want := map[string]string{
		"overview":    "一句话概述。",
		"impact":      "危害很大。\n\n**严重等级**：高",
		"repro":       "### 步骤 1：准备\n\n```bash\n## 这行在代码块里，不是标题\ncurl -s https://a.test/\n```\n\n### 步骤 2：利用",
		"evidence":    "```\nHTTP/1.1 200 OK\n```",
		"remediation": "1. 升级到最新版本\n2. 加权限校验",
	}
	for key, value := range want {
		if s[key] != value {
			t.Fatalf("%s =\n%q\nwant\n%q", key, s[key], value)
		}
	}
	if len(s) != len(want) {
		t.Fatalf("一级标题不算章节、未知章节不收录：%v", s)
	}
}

func TestSplitSectionsHeadingVariants(t *testing.T) {
	md := "## 一、漏洞描述：\n描述。\n\n## 7. 影响 ##\n影响。\n\n## **复现过程**\n步骤。\n\n## 修复建议（含加固）\n建议。\n\n### 受影响范围\n范围。\n\n## 受影响范围\n范围二。\n"
	s := SplitSections(md)
	// 三级标题不拆章节，留在它所属的二级章节里。
	for key, value := range map[string]string{"overview": "描述。", "impact": "影响。", "repro": "步骤。", "remediation": "建议。\n\n### 受影响范围\n范围。", "scope": "范围二。"} {
		if s[key] != value {
			t.Fatalf("%s = %q, want %q", key, s[key], value)
		}
	}
	// 空报告、没有二级标题：没有章节。
	if got := SplitSections(""); len(got) != 0 {
		t.Fatal(got)
	}
	if got := SplitSections("只有一段话，没有标题"); len(got) != 0 {
		t.Fatal(got)
	}
	// CRLF 换行。
	if got := SplitSections("## 概述\r\n第一行\r\n第二行\r\n"); got["overview"] != "第一行\r\n第二行" && got["overview"] != "第一行\n第二行" {
		t.Fatalf("CRLF：%q", got["overview"])
	}
}

func TestParseBlocks(t *testing.T) {
	md := "## 复现步骤\n\n" +
		"先登录，再访问个人中心。第二行同段。\n\n" +
		"- 第一项\n- 第二项\n  续行\n\n" +
		"1. 升级\n2. 加校验\n\n" +
		"> 引用一句话\n\n" +
		"| 参数 | 说明 |\n|---|---|\n| id | 用户编号 |\n| role | 角色 |\n\n" +
		"```http\nGET /me HTTP/1.1\nHost: a.test\n```\n\n" +
		"### 步骤 1：准备\n\n收尾一段。"
	blocks := ParseBlocks(md)
	kind := func(b Block) string { return b.Kind }
	got := make([]string, len(blocks))
	for i, b := range blocks {
		got[i] = kind(b)
	}
	if want := []string{"h", "p", "ul", "ol", "quote", "table", "code", "h", "p"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("块序列 %v，want %v", got, want)
	}
	if blocks[0].Level != 2 || blocks[0].Text != "复现步骤" || blocks[7].Level != 3 {
		t.Fatalf("标题层级：%+v %+v", blocks[0], blocks[7])
	}
	if blocks[1].Text != "先登录，再访问个人中心。第二行同段。" {
		t.Fatalf("段落：%q", blocks[1].Text)
	}
	if !reflect.DeepEqual(blocks[2].Items, []string{"第一项", "第二项续行"}) {
		t.Fatalf("无序列表：%v", blocks[2].Items)
	}
	if !reflect.DeepEqual(blocks[3].Items, []string{"升级", "加校验"}) {
		t.Fatalf("有序列表：%v", blocks[3].Items)
	}
	if blocks[4].Text != "引用一句话" {
		t.Fatalf("引用：%q", blocks[4].Text)
	}
	if !reflect.DeepEqual(blocks[5].Rows, [][]string{{"参数", "说明"}, {"id", "用户编号"}, {"role", "角色"}}) {
		t.Fatalf("表格：%v", blocks[5].Rows)
	}
	if blocks[6].Language != "http" || blocks[6].Text != "GET /me HTTP/1.1\nHost: a.test" {
		t.Fatalf("代码块：%+v", blocks[6])
	}
	if blocks[8].Text != "收尾一段。" {
		t.Fatalf("收尾：%q", blocks[8].Text)
	}
}

func TestParseBlocksLooseEnds(t *testing.T) {
	// 没闭合的代码块：吃到结尾，不丢内容。
	blocks := ParseBlocks("```\nabc")
	if len(blocks) != 1 || blocks[0].Kind != "code" || blocks[0].Text != "abc" {
		t.Fatalf("%+v", blocks)
	}
	// 空输入。
	if blocks = ParseBlocks("  \n\n"); len(blocks) != 0 {
		t.Fatalf("%+v", blocks)
	}
	// 只有分隔线的表格残片不当表格。
	blocks = ParseBlocks("| a | b |\n后面是正文")
	if len(blocks) != 1 || blocks[0].Kind != "p" {
		t.Fatalf("%+v", blocks)
	}
}

func TestInlineRuns(t *testing.T) {
	cases := []struct {
		in   string
		want []Run
	}{
		{"纯文本", []Run{{Text: "纯文本"}}},
		{"带 `code` 片段", []Run{{Text: "带 "}, {Text: "code", Code: true}, {Text: " 片段"}}},
		{"**加粗**开头", []Run{{Text: "加粗", Bold: true}, {Text: "开头"}}},
		{"见[文档](https://a.test/x)说明", []Run{{Text: "见文档说明"}}},
		{"![步骤 1 截图](findings/screenshots/a.png)", []Run{{Text: "［截图：步骤 1 截图］"}}},
		{"`a` 与 **b** 与 `c`", []Run{{Text: "a", Code: true}, {Text: " 与 "}, {Text: "b", Bold: true}, {Text: " 与 "}, {Text: "c", Code: true}}},
		{"未闭合的 `code", []Run{{Text: "未闭合的 `code"}}},
	}
	for _, tc := range cases {
		if got := InlineRuns(tc.in); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("InlineRuns(%q)\n got %+v\nwant %+v", tc.in, got, tc.want)
		}
		if plain := InlineText(tc.in); strings.ContainsAny(plain, "`*[]()") && !strings.Contains(tc.in, "未闭合") {
			t.Fatalf("InlineText(%q) 应去掉行内标记：%q", tc.in, plain)
		}
	}
}

func TestInlineText(t *testing.T) {
	if got := InlineText("见[文档](https://a.test/x)与 `code` 与 **粗体**"); got != "见文档与 code 与 粗体" {
		t.Fatalf("%q", got)
	}
}
