package redact

import "strings"

// Markdown 脱敏一段 Markdown：围栏代码块里按 HTTP 报文 / curl 命令处理，其余文字只脱地址里的查询串。
// 行数不变，行尾与围栏原样保留。报告正文、人工写的交付内容在入库或导出前走这里。
func Markdown(text string) (string, bool) {
	if text == "" {
		return text, false
	}
	lines := strings.Split(text, "\n")
	changed := false
	for i := 0; i < len(lines); i++ {
		trimmed := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(trimmed, "```") && !strings.HasPrefix(trimmed, "~~~") {
			continue
		}
		// 一个围栏块：从这之后到同种闭合围栏之前；没闭合就吃到结尾。
		fence, end := trimmed[:3], i+1
		for end < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[end]), fence) {
			end++
		}
		if end > i+1 {
			block := strings.Join(lines[i+1:end], "\n")
			if next, _ := HTTPMessage(block); next != block {
				for j, line := range strings.Split(next, "\n") {
					lines[i+1+j] = line
				}
				changed = true
			}
		}
		i = end
	}
	out := strings.Join(lines, "\n")
	if next, _ := URLTokens(out); next != out {
		out, changed = next, true
	}
	return out, changed
}

// Evidence 脱一段证据原文，返回新内容与是否改过。证据的形态不固定：可能是一条裸的请求、
// 一条 curl 命令、「命令 + 输出」，也可能是「一段说明 + 围栏代码块」。只按报文处理时，
// 后一种在第一段空行之前是说明文字，认不出请求，围栏里的凭据头会漏掉；所以先按 Markdown
// 处理围栏与地址，再按报文 / curl 处理裸的那一部分。
func Evidence(text string) (string, bool) {
	next, changed := Markdown(text)
	after, changedAgain := HTTPMessage(next)
	return after, changed || changedAgain
}
