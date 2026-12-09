package report

import (
	"regexp"
	"strings"
	"unicode"
)

// 详细报告（Agent 写的 Markdown）的拆解工具：按二级标题分章节、把正文拆成块、把行内标记拆成片段。
// 交付报告的五段内容从这里来（report/delivery.go），Word 渲染也用同一套块结构（report/docx.go）。

// Sections 是按二级标题拆开的章节，键是章节别名表（sectionAliases）里的规范名。
// 三级及以下的标题不拆章节，原文留在它所属的二级章节里。
type Sections map[string]string

// 章节别名：标题归一化（去序号、去括号补充、去标点空白、转小写）之后查这张表。
// 左边写的是归一化之后的形态，所以不带空格和标点。
var sectionAliases = map[string]string{
	"概述": "overview", "简介": "overview", "漏洞概述": "overview", "漏洞描述": "overview", "描述": "overview",
	"漏洞简介": "overview", "背景": "overview", "overview": "overview", "description": "overview", "summary": "overview",
	"影响与危害": "impact", "影响": "impact", "危害": "impact", "漏洞危害": "impact", "危害分析": "impact",
	"风险分析": "impact", "影响分析": "impact", "风险与影响": "impact", "impact": "impact", "risk": "impact",
	"受影响范围": "scope", "影响范围": "scope", "受影响资产": "scope", "影响资产": "scope", "受影响系统": "scope", "scope": "scope",
	"复现步骤": "repro", "复现过程": "repro", "漏洞复现": "repro", "重现步骤": "repro", "复现": "repro",
	"验证过程": "repro", "验证步骤": "repro", "利用过程": "repro", "复现与验证": "repro", "steps": "repro", "reproduction": "repro",
	"证据": "evidence", "漏洞证据": "evidence", "证据材料": "evidence", "evidence": "evidence",
	"poc": "poc", "漏洞利用": "poc", "exploit": "poc",
	"根因分析": "cause", "原因分析": "cause", "根因": "cause", "成因分析": "cause", "漏洞成因": "cause", "cause": "cause",
	"修复建议": "remediation", "修复方案": "remediation", "整改建议": "remediation", "解决方案": "remediation",
	"修复措施": "remediation", "安全建议": "remediation", "加固建议": "remediation", "修复": "remediation",
	"remediation": "remediation", "fix": "remediation", "recommendations": "remediation",
}

var (
	numberingRe = regexp.MustCompile(`^(?:[0-9一二三四五六七八九十百]+[.、．:：)）]|[（(][0-9一二三四五六七八九十]+[)）]|第[0-9一二三四五六七八九十]+[章节部分])\s*`)
	parenRe     = regexp.MustCompile(`[（(][^（）()]*[)）]`)
	noiseRe     = regexp.MustCompile(`[\s*_:：，,。.!！?？\-—―~～]+`)
	bulletRe    = regexp.MustCompile(`^[-*+]\s+(.*)$`)
	orderedRe   = regexp.MustCompile(`^\d{1,3}[.、)]\s+(.*)$`)
	separatorRe = regexp.MustCompile(`^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?$`)
	inlineRe    = regexp.MustCompile("!(\\[[^\\]]*\\])\\([^)]*\\)|`([^`]+)`|\\*\\*([^*]+)\\*\\*|\\[([^\\]]+)\\]\\([^)]*\\)")
)

// headingAt 判断一行（已 TrimSpace）是不是 Markdown 标题，返回层级与标题正文。
// 只把「# 后紧跟 ASCII 标识符字符」的写法当正文（`#include`、`#hashtag`、`#!/bin/sh`），
// 其余都算标题——包括 `##复现步骤`、`##概述` 这类 # 后不带空格的 CJK 标题（模型写中文
// 报告时经常省略空格）。把 CJK 标题当正文会让它下面的内容并进上一章节，复现段被截断。
func headingAt(line string) (level int, text string, ok bool) {
	i := 0
	for i < len(line) && line[i] == '#' {
		i++
	}
	if i == 0 || i > 6 {
		return 0, "", false
	}
	rest := line[i:]
	if rest != "" {
		switch c := rest[0]; {
		case c == '!' || c == '_' || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'):
			return 0, "", false
		}
	}
	text = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(rest), "#"))
	return i, text, true
}

func isHeadingLine(line string) bool {
	_, _, ok := headingAt(line)
	return ok
}

// SplitSections 按二级标题拆章节。一级标题当文档标题；不认识的章节名不单列（它下面的正文并进
// 上一个已识别章节，不丢内容）；代码块里的 # 行不算标题。# 后不带空格的 CJK 标题（「##复现步骤」）照常算标题。
// 同一章节出现两次（同义标题也算同一章节），按出现顺序用空行追加：先「概述」写提要、
// 再「漏洞描述」写详细内容是最常见的写法，只留第一处会把细节丢掉；后出现的空章节
// 不会把前面的内容顶掉。
func SplitSections(md string) Sections {
	out := Sections{}
	current := ""
	var buf strings.Builder
	flush := func() {
		if current != "" {
			if text := strings.TrimSpace(buf.String()); text != "" {
				if prev := out[current]; prev != "" {
					out[current] = prev + "\n\n" + text
				} else {
					out[current] = text
				}
			}
		}
		buf.Reset()
	}
	fence := ""
	for _, line := range strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if fence != "" {
			if strings.HasPrefix(trimmed, fence) {
				fence = ""
			}
		} else if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			fence = trimmed[:3]
		} else if level, title, ok := headingAt(trimmed); ok && level <= 2 {
			// 认不出的 1/2 级标题（「## 前置条件」这类表外写法）不清空 current：
			// 它只是正文的一部分，丢正文会让「漏洞复现」被静默截断却仍判 Ready。
			if next := canonicalSection(title); next != "" {
				flush()
				current = next
				continue
			}
		}
		if current != "" {
			buf.WriteString(line)
			buf.WriteString("\n")
		}
	}
	flush()
	return out
}

// canonicalSection 把一个标题归到规范章节；对不上返回空串。
func canonicalSection(title string) string {
	name := strings.NewReplacer("*", "", "`", "", "_", "").Replace(title)
	for {
		loc := numberingRe.FindStringIndex(name)
		if loc == nil {
			break
		}
		name = name[loc[1]:]
	}
	name = parenRe.ReplaceAllString(name, "")
	key := strings.ToLower(noiseRe.ReplaceAllString(name, ""))
	return sectionAliases[key]
}

// Block 是 Markdown 正文里的一块。
type Block struct {
	Kind     string     // h / p / ul / ol / quote / table / code
	Level    int        // h：1–6
	Text     string     // h / p / quote / code；p 与 quote 保留行内标记，渲染时用 InlineRuns 拆
	Items    []string   // ul / ol
	Rows     [][]string // table：第一行是表头
	Language string     // code
}

// ParseBlocks 把一段 Markdown 拆成块。覆盖标题、段落、有序 / 无序列表、引用、管道表格、围栏代码；
// 不处理的行归入段落，不丢内容。
func ParseBlocks(md string) []Block {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var out []Block
	for i := 0; i < len(lines); {
		t := strings.TrimSpace(lines[i])
		var next int
		switch {
		case t == "":
			next = i + 1
		case strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~"):
			fence, lang := t[:3], strings.TrimSpace(t[3:])
			var code []string
			next = i + 1
			for next < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[next]), fence) {
				code = append(code, lines[next])
				next++
			}
			if next < len(lines) {
				next++
			}
			out = append(out, Block{Kind: "code", Language: lang, Text: strings.Join(code, "\n")})
		case isHeadingLine(t):
			level, text, _ := headingAt(t)
			out = append(out, Block{Kind: "h", Level: level, Text: InlineText(text)})
			next = i + 1
		case strings.HasPrefix(t, ">"):
			var quoted []string
			next = i
			for next < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[next]), ">") {
				quoted = append(quoted, strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[next]), ">")))
				next++
			}
			out = append(out, Block{Kind: "quote", Text: joinSoftLines(quoted)})
		case isTableRow(t) && i+1 < len(lines) && separatorRe.MatchString(strings.TrimSpace(lines[i+1])):
			var rows [][]string
			next = i
			for next < len(lines) && isTableRow(strings.TrimSpace(lines[next])) {
				if !separatorRe.MatchString(strings.TrimSpace(lines[next])) {
					rows = append(rows, tableCells(strings.TrimSpace(lines[next])))
				}
				next++
			}
			out = append(out, Block{Kind: "table", Rows: rows})
		case bulletRe.MatchString(t):
			var items []string
			items, next = parseList(lines, i, bulletRe, orderedRe)
			out = append(out, Block{Kind: "ul", Items: items})
		case orderedRe.MatchString(t):
			var items []string
			items, next = parseList(lines, i, orderedRe, bulletRe)
			out = append(out, Block{Kind: "ol", Items: items})
		default:
			var text string
			text, next = parseParagraph(lines, i)
			out = append(out, Block{Kind: "p", Text: text})
		}
		i = next
	}
	return out
}

func isTableRow(line string) bool {
	return strings.HasPrefix(line, "|") && strings.HasSuffix(line, "|") && strings.Count(line, "|") >= 2
}

func tableCells(row string) []string {
	row = strings.TrimPrefix(strings.TrimSuffix(row, "|"), "|")
	cells := strings.Split(row, "|")
	out := make([]string, len(cells))
	for i, cell := range cells {
		out[i] = InlineText(strings.TrimSpace(cell))
	}
	return out
}

// parseParagraph 收到空行或另一个块的开始为止；软换行按中英文决定要不要补空格。
func parseParagraph(lines []string, start int) (string, int) {
	var parts []string
	i := start
	for ; i < len(lines); i++ {
		t := strings.TrimSpace(lines[i])
		if t == "" || isHeadingLine(t) || bulletRe.MatchString(t) || orderedRe.MatchString(t) ||
			strings.HasPrefix(t, ">") || strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~") {
			break
		}
		parts = append(parts, t)
	}
	return joinSoftLines(parts), i
}

// parseList 收集连续的同类列表项；缩进的续行并入上一项。
func parseList(lines []string, start int, item, other *regexp.Regexp) ([]string, int) {
	var items []string
	i := start
	for i < len(lines) {
		m := item.FindStringSubmatch(strings.TrimSpace(lines[i]))
		if m == nil {
			break
		}
		parts := []string{m[len(m)-1]}
		i++
		for i < len(lines) && (strings.HasPrefix(lines[i], " ") || strings.HasPrefix(lines[i], "\t")) {
			sub := strings.TrimSpace(lines[i])
			if sub == "" || item.MatchString(sub) || other.MatchString(sub) || isHeadingLine(sub) || strings.HasPrefix(sub, "```") || strings.HasPrefix(sub, ">") {
				break
			}
			parts = append(parts, sub)
			i++
		}
		items = append(items, InlineText(joinSoftLines(parts)))
	}
	return items, i
}

// joinSoftLines 把同一段里的几行接起来：两侧有一边是中文就不补空格，否则补一个。
func joinSoftLines(parts []string) string {
	var b strings.Builder
	prev := ""
	for _, part := range parts {
		if part == "" {
			continue
		}
		if prev != "" && !endsWithCJK(prev) && !startsWithCJK(part) {
			b.WriteString(" ")
		}
		b.WriteString(part)
		prev = part
	}
	return b.String()
}

func endsWithCJK(s string) bool {
	last, _ := utf8LastRune(s)
	return isCJKPunct(last)
}

func startsWithCJK(s string) bool {
	for _, r := range s {
		return isCJKPunct(r)
	}
	return false
}

func utf8LastRune(s string) (rune, bool) {
	var last rune
	for _, r := range s {
		last = r
	}
	return last, s != ""
}

// isCJKPunct 把汉字、假名、谚文与全角标点都算作「中文一侧」。
func isCJKPunct(r rune) bool {
	return unicode.Is(unicode.Han, r) || unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r) || (r >= 0x3000 && r <= 0x303F) || (r >= 0xFF00 && r <= 0xFFEF)
}

// Run 是一段同格式的文字。
type Run struct {
	Text string
	Code bool
	Bold bool
}

// InlineRuns 把一行文字拆成片段：`代码`、**加粗**；链接只留文字，图片换成「［截图：说明］」占位。
func InlineRuns(text string) []Run {
	var runs []Run
	add := func(r Run) {
		if r.Text == "" {
			return
		}
		if n := len(runs); n > 0 && runs[n-1].Code == r.Code && runs[n-1].Bold == r.Bold {
			runs[n-1].Text += r.Text
			return
		}
		runs = append(runs, r)
	}
	for text != "" {
		loc := inlineRe.FindStringSubmatchIndex(text)
		if loc == nil {
			add(Run{Text: text})
			break
		}
		add(Run{Text: text[:loc[0]]})
		switch {
		case loc[2] >= 0:
			add(Run{Text: "［截图：" + InlineText(text[loc[2]+1:loc[3]-1]) + "］"})
		case loc[4] >= 0:
			add(Run{Text: text[loc[4]:loc[5]], Code: true})
		case loc[6] >= 0:
			add(Run{Text: text[loc[6]:loc[7]], Bold: true})
		default:
			add(Run{Text: text[loc[8]:loc[9]]})
		}
		text = text[loc[1]:]
	}
	return runs
}

// InlineText 去掉行内标记，只留文字。
func InlineText(text string) string {
	var b strings.Builder
	for _, run := range InlineRuns(text) {
		b.WriteString(run.Text)
	}
	return b.String()
}
