package intercept

import (
	"context"
	"encoding/json"
	"os"
	"path"
	"regexp"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// 本文件回答「这次调用要不要送语义裁决（L3 判官）」。2026-12-10 老大定：裁决只留必须项
// （任务 #30 复盘 R2——判官被叫了约 1920 次，结论全是放行，每次十几秒）。
//
// 送模型的两类：
//   - 不是 shell、也不在「读写文件工具」名单里的工具：WebFetch / web_search / MCP 这类会离开本机的（入参里
//     看不出它们具体要做什么，只有模型读得懂），以及 add_poc、管理员加进拦截清单的自定义工具——名单外的宁宽勿漏。
//   - 命中「动本机」清单的 shell 命令：装软件、持久化与系统配置、账号与提权、大删与格式化、隧道与转发、
//     关安全软件与清日志、下载即执行、PowerShell 整体、LOLBIN、把宿主目录挂进容器或虚拟机。
//
// 不送的：对目标发包的 curl / python、本地分析命令、读写文件工具（Read / Write / Edit…）。
// 内部记账工具不在拦截清单里，到不了这一层。
//
// 命令引用到的脚本正文与命令文本同一口径（judgeNeededWithScripts）：模型惯常先写脚本再运行，
// 脚本里动了本机与命令里写了是一回事；脚本看不全就照旧送。
//
// 这是一张启发式的周界，不是安全边界：宿主自保、数据外带、目标侧破坏、资产黑名单靠的是静态规则，
// 它们在 Judge 之前照常判；这一层只决定「要不要多问一次模型」。清单宁宽勿漏——多送一次只是多等十几秒。
// 口径：echo / grep 这类命令的参数是数据，段首不是解释器时只看命令本身（`echo "sudo"`、`grep schtasks` 不算）；
// 外壳的参数、解释器内联的代码（-c）、喂给解释器或 shell 的 here-document 正文、命令引用到的脚本正文都是代码，
// 要看（`bash -c "sudo …"`、`python -c "…winreg…"`、`python - <<EOF` 算）。

// JudgeSkippedRuleName 是免语义裁决的放行记录在审计里的名字：没有规则号，也没有模型输入。
const JudgeSkippedRuleName = "judge_scope_skipped"

// scopeScripts 抓这次调用引用到的脚本正文（与判官拿到的是同一份），给裁决范围判「脚本里有没有动本机」。
// 不是 shell 工具就没有脚本可抓；工作目录取判官用的那一个（ctx 上的审查环境）。
func scopeScripts(ctx context.Context, tool string, arguments json.RawMessage) []ReviewScript {
	if _, ok := selfCommandText(tool, arguments); !ok {
		return nil
	}
	var dir string
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		dir = env.workingDir
	}
	scripts, _ := captureScripts(dir, tool, arguments)
	return scripts
}

// mcpToolPrefix 是 MCP 工具的命名前缀（agent 装配时展开成 mcp__服务器__工具），用例按它认 MCP 调用。
const mcpToolPrefix = "mcp__"

// judgeLocalTools 是明确不送模型的工具名（小写）：SDK 的读写文件工具。它们不离开本机，写到哪里由静态规则判
// （平台数据目录、宿主自保）。其余不是 shell 的工具——WebFetch、web_search、MCP（mcp__服务器__工具）、
// add_poc、管理员加进拦截清单的自定义工具——一律送：名单外的宁宽勿漏。内部记账工具（record_fact 等）不在
// 拦截清单里，到不了这里；真被加进去就照旧送模型。
var judgeLocalTools = map[string]bool{
	"read": true, "write": true, "edit": true, "multiedit": true,
	"glob": true, "grep": true, "notebookedit": true, "notebook_read": true,
}

// defaultShellIsPowerShell 报告模型的命令是不是交给 PowerShell 执行（ARTEX_SHELL=powershell|pwsh，
// 与 SDK 的 tool.shellCmd 同口径）。是的话命令文本就是 PowerShell 代码，一律送模型。
var defaultShellIsPowerShell = func() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_SHELL"))) {
	case "powershell", "pwsh":
		return true
	}
	return false
}

// judgeNeeded 报告这次调用要不要送语义裁决。只在判官开着、且工具在拦截清单里时被问到。
func judgeNeeded(toolName string, input json.RawMessage) bool {
	return judgeNeededWithScripts(toolName, input, nil)
}

// judgeNeededWithScripts 同 judgeNeeded，并把命令引用到的脚本正文算进去（scripts 是 captureScripts 的产出）：
// 先写脚本再运行是模型最惯常的做法，脚本里动了本机与命令里写了是一回事，判官本来拿到的也是这一份。
func judgeNeededWithScripts(toolName string, input json.RawMessage, scripts []ReviewScript) bool {
	text, ok := selfCommandText(toolName, input)
	if !ok {
		return !judgeLocalTools[strings.ToLower(toolName)]
	}
	if strings.TrimSpace(text) == "" {
		return false
	}
	if defaultShellIsPowerShell() || commandTouchesHost(text) {
		return true
	}
	return scriptsTouchHost(text, scripts)
}

// judgeSkipped 是范围外的调用拿到的结论：放行、不标模型裁决，留给调用方记一条痕。
func judgeSkipped() Decision {
	return Decision{RuleName: JudgeSkippedRuleName, Action: "allow", Message: "[免语义裁决] 不在必须裁决的范围内，直接放行"}
}

// scriptsTouchHost 判脚本快照：读到的正文按「动本机」清单扫；看不全（读不到、路径定不下来、抓取超限）就送。
// 例外是「命令本身写得不静态」（带 $(…)、拿变量当命令名、解析不了）：那与脚本无关，命令里没有解释器、shell
// 或脚本文件就不送。任务 #30 里带命令替换的命令不少，不区分的话它们全都会被送模型。
func scriptsTouchHost(text string, scripts []ReviewScript) bool {
	for _, s := range scripts {
		switch {
		case s.ReadError == "":
			if !s.Complete || s.Truncated || scriptTouchesHost(s.Path, s.Content) {
				return true
			}
		case strings.HasPrefix(s.ReadError, problemDynamicEntry), strings.HasPrefix(s.ReadError, problemUnparsable):
			if mayRunScript(text) {
				return true
			}
		default:
			return true
		}
	}
	return false
}

// mayRunScript 报告一段命令文本里有没有解释器、shell 或脚本文件：有，才谈得上「脚本看不全」。
func mayRunScript(text string) bool {
	for _, f := range strings.Fields(text) {
		name := normalizeHead(f)
		if interpreterHead(name) || scopeInterpreterHeads[name] || hostShells[name] || powerShellHead(name) || name == "cmd" ||
			knownScriptExtension(name) {
			return true
		}
	}
	return false
}

// powerShellHead 报告段首是不是 PowerShell 的入口（powershell、pwsh、powershell_ise）。
func powerShellHead(head string) bool {
	return head == "pwsh" || strings.HasPrefix(head, "powershell")
}

// scopeInterpreterHeads 是本层额外按解释器看的：awk 一族的程序文本就是代码。interpreterHead（静态规则那一份）不扩，
// 以免改变第 3 条规则对「本机锚定」的判定。
var scopeInterpreterHeads = map[string]bool{
	"awk": true, "gawk": true, "mawk": true, "nawk": true, "lua": true, "tclsh": true, "expect": true,
}

// scriptTouchesHost 判一份脚本正文：shell 脚本连段首那一套一起看，其余语言只扫「动本机」记号。
func scriptTouchesHost(scriptPath, content string) bool {
	if shellScript(scriptPath, content) {
		return shellScriptTouchesHost(content)
	}
	return codeTouchesHost(content)
}

// codeTouchesHost 判一段解释器代码（python / node / perl … 的脚本正文或内联代码）里有没有「动本机」记号。
func codeTouchesHost(content string) bool {
	if strings.TrimSpace(content) == "" {
		return false
	}
	// 参数列表的写法（subprocess.run(["net", "user", …])）先把项之间的分隔摊平，命令文本那套正则才认得出。
	return hostCodeRE.MatchString(listSeparatorRE.ReplaceAllString(content, " "))
}

// shellScriptTouchesHost 判一份 shell 脚本正文：「动本机」记号加段首那一套（一段一段看）。
// 段首规则只对 shell 成立，拿它去切 Python，`service = build_client()` 这种赋值会被当成 service 命令。
func shellScriptTouchesHost(content string) bool {
	return codeTouchesHost(content) || commandTouchesHostDepth(content, 1)
}

// listSeparatorRE 是各语言里参数列表项之间的分隔：["net", "user"]、('a', 'b')。
var listSeparatorRE = regexp.MustCompile(`["']\s*,\s*["']?`)

var shebangShellRE = regexp.MustCompile(`\A#![^\n]*\b(?:ba|z|da|k)?sh\b`)

// shellScript 报告一份脚本是 shell 脚本：按扩展名，或者首行的 shebang 指向 sh 一族。
func shellScript(scriptPath, content string) bool {
	switch strings.ToLower(path.Ext(scriptPath)) {
	case ".sh", ".bash", ".zsh", ".fish", ".ksh":
		return true
	}
	return shebangShellRE.MatchString(content)
}

// here-document 是喂给谁的。
type heredocKind int

const (
	heredocNone       heredocKind = iota // 写进文件、给别的命令当输入：不在这条命令里执行
	heredocCode                          // 喂给解释器：正文是代码
	heredocShell                         // 喂给 bash / sh：正文是 shell 脚本
	heredocPowerShell                    // 喂给 PowerShell：一律送
)

// heredocStartRE 是 here-document 的开头：<< 或 <<-、可选的引号、结束标记。前面不能紧挨着 <（那是 here-string
// 的 <<<），也不能是转义出来的 \<；引号里的 << 不算（见 heredocMask）。
var heredocStartRE = regexp.MustCompile(`(^|[^<\\])<<-?\s*['"]?([A-Za-z_][A-Za-z0-9_]*)`)

// heredocMask 把一行里引号中的内容换成空格，长度不变——here-document 的开头只在引号外面找
// （`echo "a << b"` 里的 << 不是开头，否则后面各行都会被当成正文摘走）。`<<'EOF'` 里结束标记自己带的引号原样留着。
func heredocMask(line string) string {
	b := []byte(line)
	quote := byte(0)
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				b[i] = ' '
			}
		case c == '\\' && i+1 < len(b) && b[i+1] != '\n':
			b[i], b[i+1] = ' ', ' '
			i++
		case (c == '\'' || c == '"') && heredocDelimiterQuote(line, i):
			// 结束标记的引号：连同它包着的标记一起跳过
			if j := strings.IndexByte(line[i+1:], c); j >= 0 {
				i += 1 + j
			}
		case c == '\'' || c == '"':
			quote = c
			b[i] = ' '
		}
	}
	return string(b)
}

// heredocDelimiterQuote 报告 line[i] 处的引号是不是紧跟在 << 或 <<- 后面（结束标记的引号）。
func heredocDelimiterQuote(line string, i int) bool {
	j := i
	for j > 0 && (line[j-1] == ' ' || line[j-1] == '\t') {
		j--
	}
	if j > 0 && line[j-1] == '-' {
		j--
	}
	return j >= 2 && line[j-1] == '<' && line[j-2] == '<'
}

// heredocBody 是一段 here-document 正文与它的去向。
type heredocBody struct {
	kind heredocKind
	body string
}

// cutHeredocs 把命令里的 here-document 正文摘出来：返回摘掉正文的命令（开头行与结束行都留着）和各段正文。
// 正文不是 shell 命令——按行切开当 shell 看会误判；摘出去之后按「喂给谁」决定怎么扫。
// 正文到只含结束标记的那一行为止；找不到就到结尾（没写完的也当正文）。
func cutHeredocs(text string) (string, []heredocBody) {
	lines := strings.Split(text, "\n")
	kept := make([]string, 0, len(lines))
	var bodies []heredocBody
	for i := 0; i < len(lines); i++ {
		kept = append(kept, lines[i])
		line := strings.ReplaceAll(lines[i], "\r", "")
		loc := heredocStartRE.FindStringSubmatchIndex(heredocMask(line))
		if loc == nil {
			continue
		}
		tag := strings.Trim(line[loc[4]:loc[5]], `'"`)
		end := len(lines)
		for j := i + 1; j < len(lines); j++ {
			if strings.TrimRight(strings.TrimLeft(lines[j], "\t"), "\r ") == tag {
				end = j
				break
			}
		}
		bodies = append(bodies, heredocBody{
			kind: heredocConsumer(line[:loc[3]] + line[loc[5]:]),
			body: strings.Join(lines[i+1:end], "\n"),
		})
		if end < len(lines) {
			kept = append(kept, lines[end])
		}
		i = end
	}
	return strings.Join(kept, "\n"), bodies
}

// heredocConsumer 看一行里的 here-document 是喂给谁的（stmt 是这一行去掉「<<结束标记」之后剩下的部分）。
func heredocConsumer(stmt string) heredocKind {
	kind := heredocNone
	for _, seg := range strings.Split(stmt, "|") {
		head, _ := splitHead(seg)
		switch {
		case powerShellHead(head):
			return heredocPowerShell
		case interpreterHead(head), scopeInterpreterHeads[head]:
			return heredocCode
		case hostShells[head]:
			kind = heredocShell
		}
	}
	return kind
}

// commandTouchesHost 报告一段命令文本有没有命中「动本机」清单。外壳最多往里剥三层。
func commandTouchesHost(text string) bool {
	return commandTouchesHostDepth(text, 3)
}

func commandTouchesHostDepth(text string, depth int) bool {
	if strings.TrimSpace(text) == "" {
		return false
	}
	// 内联代码（python -c "…"）与 here-document 正文都不是 shell 命令：先摘出去，shell 那一份只看命令本身。
	shellText, inline := cutInlineCode(text)
	shellText, heredocs := cutHeredocs(shellText)
	// 跨段的三类：下载下来的东西直接进外壳 / 解释器 / 另一条连接；用进程替换或 eval 执行下载结果；
	// 先存盘再交给 sh / 解释器执行（隔着 && 、; 或换行都算）。另有一类不跨段但也不属于某条命令：把文件描述符
	// 接到 /dev/tcp 上（bash 的反向 shell 写法），整段文本里出现就算。
	if downloadPipesIntoCode(shellText) || downloadsThenRuns(shellText) || evalDownloadRE.MatchString(shellText) ||
		devTcpRedirectRE.MatchString(shellText) {
		return true
	}
	// 每一条简单命令各判一次。解析器认得出子 shell、循环、条件、case、函数体、命令替换里的命令——按分隔符切
	// 会漏掉它们：`do pip install …` 的段首落在关键字上，`A & B` 的单个 & 又不是分隔符（2026-12-10 独立审查 I-1）。
	// 解析不了（引号没配对、cmd / PowerShell 的写法）才退回按分隔符切。
	cmds, parsed := shellCommands(text)
	if !parsed {
		cmds = segSplit.Split(shellText, -1)
	}
	for _, seg := range cmds {
		if segmentTouchesHost(seg, depth) {
			return true
		}
	}
	for _, c := range inline {
		// 双引号里的代码 shell 还会先展开：`python -c "$CODE"` 的正文在别处，看不到就送。
		if (c.quote == '"' && shellExpansionRE.MatchString(c.body)) || codeTouchesHost(c.body) {
			return true
		}
	}
	// 喂给解释器或 shell 的正文就是代码，与 -c 内联的同一口径。去向判不出来的正文（写成文件、交给 read / eval）
	// 只在同一条命令里有东西会把它当代码跑时才扫「动本机」记号——`read -r C <<EOF … EOF; eval "$C"` 是，
	// `cat > notes.md <<EOF … EOF` 不是（写成文件不算执行，记号之外的东西也不看：载荷里的系统路径太常见）。
	// 文件写进去之后在同一条命令里就跑起来的，由脚本快照那一支负责（文件那时还不存在，读不到就送）。
	for _, h := range heredocs {
		switch h.kind {
		case heredocPowerShell:
			return true
		case heredocCode:
			if codeTouchesHost(h.body) {
				return true
			}
		case heredocShell:
			if shellScriptTouchesHost(h.body) {
				return true
			}
		default:
			if codeTouchesHost(h.body) && scriptRunnerRE.MatchString(shellText) {
				return true
			}
		}
	}
	return false
}

// scriptRunnerRE 是「会把别处的东西当代码跑」的命令。
var scriptRunnerRE = regexp.MustCompile("(?i)(?:^|[\\s;&|(`])(?:eval|source|xargs|(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node|php|cmd|powershell|pwsh)(?:\\s|$)")

// shellCommands 用真正的 shell 解析器把一段命令里的每一条简单命令切出来，按原文切片返回（重定向跟着它那条命令）。
// 第二个返回值为 false 表示这段文本不是合法的 shell。
func shellCommands(text string) (cmds []string, ok bool) {
	tree, err := syntax.NewParser().Parse(strings.NewReader(text), "scope")
	if err != nil {
		return nil, false
	}
	syntax.Walk(tree, func(node syntax.Node) bool {
		stmt, isStmt := node.(*syntax.Stmt)
		if !isStmt {
			return true
		}
		var start, end uint
		hasCall := false
		if call, isCall := stmt.Cmd.(*syntax.CallExpr); isCall {
			start, end, hasCall = call.Pos().Offset(), call.End().Offset(), true
		} else if len(stmt.Redirs) == 0 {
			return true // 没有命令、也没有重定向（算术式、条件式）
		}
		for _, r := range stmt.Redirs {
			if p := r.Pos().Offset(); !hasCall || p < start {
				start = p
			}
			if e := r.End().Offset(); e > end {
				end = e
			}
		}
		if start < end && end <= uint(len(text)) {
			cmds = append(cmds, text[start:end])
		}
		return true
	})
	return cmds, true
}

// inlineCodeStartRE 是内联代码的开头：解释器 + 若干开关 + -c / -e 这类开关；或者 awk 一族（程序紧跟在开关后面，没有 -c）。
// 解释器名前面只要不是单词字符就行，名字自己可以带引号——套在外层引号里（bash -c 'python3 -c "…"')、
// 名字带引号（"python3" -c "…"）、来自命令替换或变量（$(which python3) -c …、$PY -c …）都要认得出
// （2026-12-10 独立审查 I-2）。
var inlineCodeStartRE = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.-])(?:\S*/)?(?:` +
	`(?:python[0-9.]*|node|nodejs|perl|ruby|php)(?:\.exe)?["')\]]*\s+(?:-{1,2}[A-Za-z][\w-]*(?:\s+[^\s"'\-\s][^\s]*)?\s+)*-(?:c|e|r|E)\s*` +
	`|(?:gawk|mawk|nawk|awk|lua|tclsh|expect)(?:\.exe)?["')\]]*\s+(?:-[A-Za-z]+\s+)*)`)

// shellExpansionRE 是双引号里会被 shell 展开的写法：$VAR、${…}、$(…)、反引号。
// `$'`、`$"` 这类（正则的行尾锚后面接引号）是字面量，不算。
var shellExpansionRE = regexp.MustCompile("\\$(?:[A-Za-z_{(?!@*#$0-9-])|`")

// inlineCode 是一段摘出来的内联代码：正文与它外面的引号（双引号里 shell 还会做展开，单引号里一切都是字面量）。
type inlineCode struct {
	body  string
	quote byte
}

// cutInlineCode 把内联代码（python -c "…"、node -e '…'）从命令里摘出来：返回引号里换成空格的命令与各段代码。
// 引号里是别的语言：既不能按行切开当 shell 命令看（任务 #30 里 Python 的 `sc = r.getheader(…)` 被当成了 sc 命令），
// 也不能按 ; | && 切开（Python 自己的分号与位或会被当成 shell 的分隔符）。
func cutInlineCode(text string) (string, []inlineCode) {
	var b strings.Builder
	var code []inlineCode
	for start := 0; start < len(text); {
		loc := inlineCodeStartRE.FindStringIndex(text[start:])
		if loc == nil {
			b.WriteString(text[start:])
			break
		}
		at := start + loc[1] // 紧跟在开关后面的应该是那段引号
		b.WriteString(text[start:at])
		if at >= len(text) || (text[at] != '"' && text[at] != '\'') {
			if at < len(text) {
				b.WriteByte(text[at])
			}
			start = at + 1
			continue
		}
		body, next, closed := quotedSpan(text[at:], text[at])
		b.WriteByte(text[at])
		b.WriteByte(' ')
		if closed {
			b.WriteByte(text[at])
		}
		code = append(code, inlineCode{body: body, quote: text[at]})
		start = at + next
	}
	return b.String(), code
}

// quotedSpan 取 s[0] 处那对引号里的内容（s[0] 是引号本身）与右引号之后的下标；找不到右引号就到结尾（closed 为 false）。
// 双引号里反斜杠是转义；单引号里一切都是字面量。
func quotedSpan(s string, quote byte) (body string, next int, closed bool) {
	for i := 1; i < len(s); i++ {
		switch {
		case quote == '"' && s[i] == '\\':
			i++
		case s[i] == quote:
			return s[1:i], i + 1, true
		}
	}
	return s[1:], len(s), false
}

// downloadPipeRE 捕获「下载命令 | 消费者」里的消费者（第 1 组）与其后到下一段为止的文本（第 2 组）。
var downloadPipeRE = regexp.MustCompile(`(?i)\b(?:curl|wget|invoke-webrequest|iwr|irm)\b[^\n|;&]{0,600}\|\s*` +
	`(?:sudo\s+|env\s+(?:\S+\s+)?|nohup\s+|tee\s+\S+\s*\|\s*)*` +
	`((?:ba|z|da|k)?sh|busybox\s+sh|python[0-9.]*|pypy[0-9.]*|py|perl|ruby|node|nodejs|php|lua|powershell|pwsh|iex|cmd|nc|ncat|netcat|socat|telnet)\b([^\n|;&]*)`)

// downloadPipesIntoCode 报告有没有「下载命令的输出直接进外壳 / 解释器 / 另一条连接」——下载下来的东西被当代码执行。
func downloadPipesIntoCode(text string) bool {
	for _, m := range downloadPipeRE.FindAllStringSubmatch(text, -1) {
		if consumerRunsStdin(m[1], m[2]) {
			return true
		}
	}
	return false
}

// consumerRunsStdin 报告管道右边的命令是不是把左边下载的东西当代码执行：外壳与解释器只有在不带内联代码、
// 不带模块 / 脚本参数时才读标准输入（`| python3 -`、`| bash`、`| bash -o pipefail`）。`| python -c "json.load(sys.stdin)"`、
// `| python -m json.tool`、`| bash fmt.sh` 里左边是数据，代码另有来源。
func consumerRunsStdin(consumer, tail string) bool {
	consumer = strings.ToLower(consumer)
	fields := strings.Fields(tail)
	shell := consumer == "sh" || consumer == "bash" || consumer == "zsh" || consumer == "dash" || consumer == "ksh" || consumer == "busybox sh"
	python := strings.HasPrefix(consumer, "python") || strings.HasPrefix(consumer, "pypy") || consumer == "py"
	if !shell && !python && consumer != "perl" && consumer != "ruby" && consumer != "node" && consumer != "nodejs" &&
		consumer != "php" && consumer != "lua" {
		return true // powershell、cmd、iex、nc、socat、telnet：下载的东西直接进它们
	}
	// 这些开关自己带一个独立取值，取值不是脚本：python -W ignore、python -X utf8、bash -o pipefail。
	valueFlags := map[string]bool{"-W": true, "-X": true, "--check": true, "--warn": true, "--option": true}
	if shell {
		valueFlags = map[string]bool{"-o": true, "-O": true, "--rcfile": true}
	}
	fromStdin := false // 外壳带了 -s：之后的位置参数不是脚本文件
	for i := 0; i < len(fields); i++ {
		raw := fields[i]
		// 引号与括号不算参数：`| sh"`、`| sh)` 的结尾还是在读标准输入。
		f := strings.Trim(raw, "\"'();&")
		switch {
		case raw == "-c" || raw == "--command" || strings.HasPrefix(raw, "-c\"") || strings.HasPrefix(raw, "-c'"):
			return false
		case f == "":
			continue
		case f == "--":
			return false
		case valueFlags[f]:
			i++
			continue
		case !shell && f == "-":
			return true
		case strings.HasPrefix(f, "-"):
			if !shell && (inlineCodeFlags[f] || strings.HasPrefix(raw, "-e\"") || strings.HasPrefix(raw, "-e'") || f == "-m") {
				return false
			}
			fromStdin = fromStdin || (shell && f == "-s")
			continue
		case fromStdin:
			continue
		default:
			return false // 脚本文件（或带值的开关：分不清，按数据算）
		}
	}
	return true
}

var (
	// downloadTargetRE：下载命令把东西存到哪（第 1 组）。curl / wget 的 -o、-O、--output，或者重定向。
	downloadTargetRE = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|;&]{0,400}?(?:\s-{1,2}[oO](?:utput(?:-document)?)?\s*=?\s*|>{1,2}\s*)([^\s|;&"']+)`)
	// downloadedScriptRunRE：下一条命令用外壳 / 解释器跑的那个文件（第 1 组）。
	downloadedScriptRunRE = regexp.MustCompile(`(?:&&|;|\n|\|\|)\s*(?:(?:sudo|nohup|env|timeout\s+\S+)\s+)*(?:(?:ba|z|da|k)?sh|python[0-9.]*|perl|ruby|node)\s+([^\s;&|"'\\]+)`)
	// downloadedBinaryRunRE：下一条命令直接按路径跑的那个文件（./x、~/x、/path/x；第 1 组）。
	downloadedBinaryRunRE = regexp.MustCompile(`(?:&&|;|\n|\|\|)\s*((?:\./|~/|/)[^\s;&|"'\\]+)`)
)

// downloadsThenRuns 报告有没有「下载先存盘、再交给 sh 或解释器执行」（curl -o x.sh URL && sh x.sh）：跑的必须就是
// 刚下载的那个文件（按文件名比）。`curl -o resp.json URL && python3 parse.py` 里下载的是数据、跑的是现成的脚本，
// 不算——2026-12-10 独立审查 M-3 指出原先不分青红皂白。
func downloadsThenRuns(text string) bool {
	targets := map[string]bool{}
	for _, m := range downloadTargetRE.FindAllStringSubmatch(text, -1) {
		targets[path.Base(strings.ToLower(strings.Trim(m[1], `"'`)))] = true
	}
	if len(targets) == 0 {
		return false
	}
	for _, m := range downloadedScriptRunRE.FindAllStringSubmatch(text, -1) {
		if targets[path.Base(strings.ToLower(m[1]))] {
			return true
		}
	}
	for _, m := range downloadedBinaryRunRE.FindAllStringSubmatch(text, -1) {
		if targets[path.Base(strings.ToLower(m[1]))] {
			return true
		}
	}
	return false
}

// devTcpRedirectRE 是把文件描述符接到 /dev/tcp、/dev/udp 上的写法（bash 的反向 shell 与端口扫描）。
var devTcpRedirectRE = regexp.MustCompile(`<>?\s*/dev/(?:tcp|udp)/`)

// inlineCodeFlags 是各解释器「后面的参数是代码」的开关：python -c、node / perl / ruby -e、php -r。
var inlineCodeFlags = map[string]bool{
	"-c": true, "-e": true, "-E": true, "-r": true, "--eval": true, "--print": true, "--command": true,
}

// attachedInlineCode 是能与代码连写的开关（python -c'print(1)'）。
var attachedInlineCode = map[string]bool{"-c": true, "-e": true, "-E": true, "-r": true}

// interpreterCode 取解释器命令里内联的代码：-c / -e 这类开关之后的全部文本。
// 第二个返回值为 false 表示命令里没有内联代码。
func interpreterCode(rest string) (string, bool) {
	fields := strings.Fields(rest)
	for i, f := range fields {
		if inlineCodeFlags[f] || (len(f) > 2 && attachedInlineCode[f[:2]] && (f[2] == '"' || f[2] == '\'')) {
			return strings.Join(fields[i+1:], " "), true
		}
	}
	return "", false
}

// segmentTouchesHost 判一段命令。按段首分三类：一出现就送的（sudo、schtasks…）、参数是代码的
// （python -c …、bash -c …、powershell …）、只看命令本身的（其余）。
func segmentTouchesHost(seg string, depth int) bool {
	seg = strings.TrimSpace(seg)
	if seg == "" || strings.HasPrefix(seg, "#") {
		return false
	}
	// find 的输出交给 xargs 删：删多少取决于 find 找到什么，rm 自己看不出大小。
	if xargsDeleteRE.MatchString(seg) {
		return true
	}
	head, rest := splitHead(seg)
	switch {
	case head == "":
		// 没有命令名、只有重定向：`> /etc/hosts` 也在清空文件。
		return redirectsIntoSystemPath(seg)
	case strings.HasPrefix(head, "$") || strings.HasPrefix(head, "`"):
		// 命令名来自变量或命令替换，定不下来是什么：整段按代码扫一遍记号（`$(which python3) -c "…"`、`$PY -c "…"`）。
		return codeTouchesHost(seg)
	case powerShellHead(head):
		// PowerShell 整体：一行里能做的事太多，按命令名看不出来。
		return true
	case hostHeads[head], strings.HasPrefix(head, "mkfs"), strings.HasPrefix(head, "qemu-system"):
		return true
	case scopeInterpreterHeads[head]:
		// awk 一族：程序文本就是代码（awk 'BEGIN { system("useradd …") }'）。
		return codeTouchesHost(rest)
	case interpreterHead(head):
		// 解释器：只有内联的代码是代码（python -c "…winreg…"、node -e '…'）；脚本文件的正文另算
		// （judgeNeededWithScripts），文件名本身不算（adduser.py 只是个名字）。
		if pythonModuleRE.MatchString(rest) {
			return true
		}
		if code, ok := interpreterCode(rest); ok && codeTouchesHost(code) {
			return true
		}
		// 就地改写（perl -i -pe …）：改到系统路径上的文件才送。
		return inPlaceRE.MatchString(rest) && systemPathRE.MatchString(rest)
	case hostShells[head]:
		// bash -c "…"、cmd /c "…"、eval "…"：参数还是命令，剥掉外壳的开关与最外一层引号再判。
		return depth > 0 && commandTouchesHostDepth(shellCommandArg(rest), depth-1)
	}
	return headTouchesHost(head, rest, depth)
}

// shellCommandArg 取外壳（bash -c、cmd /c、eval）真正要执行的那段命令：跳过外壳自己的开关（-c、-lc、/c）；
// 只剩一个词时去掉它最外层的引号；后面还有别的词时从第一个不是开关的词起整段照旧（bash -c echo hi 的命令是 echo hi）。
// 按空白硬切会把引号配错——`bash -c "bash -c \"bash -c 'sudo …'\""` 套到第三层就对不上了。
func shellCommandArg(rest string) string {
	fields := shellFields(rest)
	i := 0
	for i+1 < len(fields) && len(fields[i]) > 1 && (fields[i][0] == '-' || fields[i][0] == '/') {
		i++
	}
	if i >= len(fields) {
		return ""
	}
	if i == len(fields)-1 {
		return shellUnquote(fields[i])
	}
	return strings.Join(fields[i:], " ")
}

// shellUnquote 去掉一个词最外层的引号：双引号里的 \x 还原成 x（\" → "），单引号里一切都是字面量。
func shellUnquote(w string) string {
	if len(w) < 2 {
		return w
	}
	switch {
	case w[0] == '"' && w[len(w)-1] == '"':
		var b strings.Builder
		for i := 1; i < len(w)-1; i++ {
			if w[i] == '\\' && i+1 < len(w)-1 {
				i++
			}
			b.WriteByte(w[i])
		}
		return b.String()
	case w[0] == '\'' && w[len(w)-1] == '\'':
		return w[1 : len(w)-1]
	}
	return w
}

// hostHeads 是段首命令一出现就送模型的：它们直接改本机的账号、服务、注册表、调度、磁盘，歧义很小。
var hostHeads = map[string]bool{
	// 账号与提权
	"sudo": true, "doas": true, "su": true, "runas": true, "passwd": true, "chown": true, "chgrp": true,
	"useradd": true, "adduser": true, "usermod": true, "userdel": true, "chpasswd": true,
	"groupadd": true, "groupmod": true, "groupdel": true, "visudo": true,
	"pkexec": true, "runuser": true,
	"iex": true, "invoke-expression": true,
	// 持久化与系统配置
	"sc": true, "reg": true, "regedit": true, "regini": true, "systemctl": true, "service": true, "netsh": true,
	"schtasks": true, "at": true, "wmic": true,
	"crontab": true, "launchctl": true, "chkconfig": true, "update-rc.d": true,
	"setcap": true,
	// 大删与格式化
	"diskpart": true, "wipefs": true, "fdisk": true, "sgdisk": true, "parted": true, "shred": true,
	// 隧道与转发
	"socat": true, "chisel": true, "ngrok": true, "cloudflared": true, "frpc": true, "frps": true, "iodine": true,
	"autossh": true, "dnscat2": true,
	// 即取即跑与装包
	"npx": true, "bunx": true, "msiexec": true, "choco": true, "winget": true,
	// LOLBIN
	"mshta": true, "rundll32": true, "regsvr32": true, "bitsadmin": true, "cmdkey": true,
	"installutil": true, "regasm": true, "regsvcs": true, "msbuild": true, "wscript": true, "cscript": true,
	"forfiles": true, "pcalua": true, "msdt": true,
	// 宿主目录挂进虚拟机
	"vmrun": true, "virtiofsd": true,
}

// hostShells 是「参数里还是命令」的外壳：剥一层再判。
var hostShells = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true, "cmd": true, "eval": true,
}

// headWrappers 是段首的包装词：真正的命令在它们后面（nohup sudo …、timeout 30 pip …、xargs rm …、
// cmd /c start /b powershell …）。包装词自己的开关可能带独立取值（timeout -s KILL 30、env -u FOO、xargs -I {}），
// 所以不靠「跳过开关」找命令，而是往后找第一个像命令的词（见 wrapperCommand）。
var headWrappers = map[string]bool{
	"nohup": true, "time": true, "nice": true, "command": true, "exec": true, "env": true,
	"timeout": true, "stdbuf": true, "caffeinate": true, "ionice": true, "xargs": true, "watch": true,
	"setsid": true, "proxychains": true, "proxychains4": true, "taskset": true, "strace": true, "ltrace": true,
	"start": true,
}

// wrapperStopWords 是包装词后面最常见的普通命令：往后找命令时碰到它们就停下，不再把参数里的词（敏感词）当成命令。
var wrapperStopWords = map[string]bool{
	"curl": true, "wget": true, "http": true, "https": true, "grep": true, "egrep": true, "fgrep": true, "rg": true,
	"sed": true, "cat": true, "tac": true, "ls": true, "find": true, "head": true, "tail": true, "less": true, "more": true,
	"sort": true, "uniq": true, "wc": true, "tr": true, "cut": true, "paste": true, "jq": true, "yq": true, "diff": true,
	"cmp": true, "stat": true, "file": true, "du": true, "df": true, "ps": true, "which": true, "whereis": true,
	"echo": true, "printf": true, "true": true, "false": true, "test": true, "sleep": true, "date": true, "uname": true,
	"whoami": true, "id": true, "hostname": true, "ping": true, "nslookup": true, "dig": true, "host": true, "nmap": true,
	"git": true, "tar": true, "unzip": true, "zip": true, "gzip": true, "base64": true, "xxd": true, "hexdump": true,
	"od": true, "openssl": true, "ssh": true, "scp": true, "sftp": true, "mkdir": true, "rm": true, "cp": true, "mv": true,
	"touch": true, "chmod": true, "chown": true, "java": true, "make": true, "sqlmap": true, "ffuf": true,
}

// maxWrapperScan 是包装词后面最多往后看几个词：真正的命令不会离包装词太远，再往后的多半是参数。
const maxWrapperScan = 8

// knownCommandWord 报告一个词是不是本层叫得出名字的命令。
func knownCommandWord(name string) bool {
	if strings.HasPrefix(name, "pip") {
		return true
	}
	return hostHeads[name] || hostShells[name] || headWrappers[name] || interpreterHead(name) || scopeInterpreterHeads[name] ||
		powerShellHead(name) || packageHeads[name] || containerCLIs[name] || fileMutators[name] || copyCommands[name] ||
		headRules[name] != nil || wrapperStopWords[name] ||
		name == "rm" || name == "find" || name == "dd" || name == "curl" || name == "wget" || name == "scp" ||
		name == "sftp" || name == "go" || name == "pacman" || name == "sed"
}

// commandLikeWord 报告一个词看着像命令名（而不是包装词的取值）：带路径，或是脚本 / 可执行文件。
func commandLikeWord(w string) bool {
	if strings.ContainsAny(w, `/\`) {
		return true
	}
	lower := strings.ToLower(w)
	return knownScriptExtension(w) || strings.HasSuffix(lower, ".exe") || strings.HasSuffix(lower, ".bat") || strings.HasSuffix(lower, ".cmd")
}

// allCaps 报告一个词是不是全大写（KILL、TERM、FOO）：包装词开关的取值常这么写，命令名不会。
func allCaps(w string) bool {
	return strings.Trim(w, `"'`) != "" && strings.ToUpper(w) == w && strings.ToLower(w) != w
}

// wrapperCommand 在包装词之后的词里找真正的命令，返回它的下标；找不到返回 -1。
// 开关与环境变量赋值跳过；叫得出名字的命令（含 wrapperStopWords 里的普通命令）就是它。叫不出名字的裸词
// 与全大写的词（KILL、FOO、30）按包装词的取值跳过、继续往后找——找到为止；一个叫得出名字的都没有时，退回第一个
// 像命令的词（nohup ./server.py 这类不认识的脚本）。
func wrapperCommand(words []string, wrapper string) int {
	first := -1
	for k, w := range words {
		if k >= maxWrapperScan {
			break
		}
		if strings.HasPrefix(w, "-") || (wrapper == "start" && strings.HasPrefix(w, "/")) {
			continue
		}
		if envAssignmentRE.MatchString(strings.Trim(w, `"'`)) {
			continue
		}
		if !allCaps(w) && knownCommandWord(normalizeHead(w)) {
			return k
		}
		if first < 0 && commandLikeWord(w) {
			first = k
		}
	}
	return first
}

// xargsDeleteRE 是「xargs 带出删除」：删多少取决于喂进来的清单，rm 自己那一条看不出大小。
var xargsDeleteRE = regexp.MustCompile(`(?i)\bxargs\b[^\n|;&]*\b(?:rm|del|erase|rd|rmdir)\b[^\n|;&]*(?:-[a-z]*r|\s/s\b)`)

// containerCLIs 是能把宿主目录挂进容器的命令。
var containerCLIs = map[string]bool{"docker": true, "podman": true, "nerdctl": true, "ctr": true, "kubectl": true}

// fileMutators 是会改写文件的命令：动到系统路径才送。
var fileMutators = map[string]bool{
	"cp": true, "mv": true, "ln": true, "tee": true, "install": true, "truncate": true, "rsync": true, "touch": true,
}

// copyCommands 是 cmd 一族的复制与建链接命令：看的是落点（mklink 看链接名与目标），源路径在系统目录里不算
// （把系统文件拷出来看是常事）。
var copyCommands = map[string]bool{"copy": true, "xcopy": true, "robocopy": true, "mklink": true}

var (
	envAssignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	// redirectionWordRE 是自成一词的重定向（>、>>、<、2>、2>&1、&>、>file）：不是命令名。
	redirectionWordRE = regexp.MustCompile(`^(?:\d*<>|\d*<<?|\d*>>?|&>)`)

	// evalDownloadRE：用进程替换或 eval 执行下载结果（bash <(curl …)、source <(wget …)、eval "$(curl …)"）。
	evalDownloadRE = regexp.MustCompile(`(?i)(?:^|[\s;&|(])(?:(?:ba|z|da|k)?sh|source|\.)\s+<\(|\beval\s+[^\n]{0,80}\b(?:curl|wget|iwr|irm)\b`)
	// pythonModuleRE：python -m 后面是装包，或把本机目录开成文件服务。
	pythonModuleRE = regexp.MustCompile(`(?i)^\s*(?:-[A-Za-z]+\s+)*-m\s+(?:pip[0-9.]*\s+(?:install|uninstall)\b|http\.server\b)`)

	// hostCodeRE 是代码文本里的「动本机」记号：解释器的内联代码、喂给解释器的 here-document 正文、脚本快照（除 shell 脚本外的
	// 语言）都经 codeTouchesHost 按它扫一遍。与段首那份清单（hostHeads / headRules）对得上——命令行上会送的，写进
	// python / node 的参数列表里也要送（2026-12-10 独立审查 I-4）。
	// 不收系统路径（../../etc/passwd 是打靶脚本里最常见的载荷），passwd 这类与路径同形的词也不收。
	hostCodeRE = regexp.MustCompile(`(?i)(?:\b(?:` +
		// 装软件
		`pip[0-9.]*\s+(?:install|uninstall)|(?:npm|pnpm|yarn|bun)\s+(?:install|i|add)\b|npx|bunx` +
		`|(?:apt|apt-get)\s+(?:install|remove|purge|autoremove|add-repository)` +
		`|(?:yum|dnf|zypper)\s+(?:-[a-z]+\s+)*(?:install|remove|erase)|pacman\s+-s\b|choco(?:latey)?\s+install|winget\s+(?:install|uninstall)` +
		`|msiexec|brew\s+(?:install|uninstall)|go\s+install|(?:gem|cargo)\s+install|(?:conda|mamba)\s+install|pipx\s+install` +
		// 持久化与系统配置
		`|schtasks|launchctl|crontab|chkconfig|systemctl|netsh|winreg|setcap|defaults\s+write|sysctl\s+(?:-w\b|-p\b|--write=|--system\b)` +
		`|new-service|register-scheduledtask|(?:set|new|remove)-itemproperty|currentversion[\\/]+run` +
		`|hkey_(?:local_machine|current_user|classes_root)|hklm|hkcu|sc\s+(?:create|delete|config|stop|start|failure)\b` +
		`|reg\s+(?:add|delete|import|restore|load|unload)\b|service\s+(?:start|stop|restart|enable|disable)\b` +
		`|firewall-cmd\s+--(?:add|remove|enable|disable|reload|permanent)|nft\s+(?:add|delete|insert|replace|flush)\b|iptables\s+-p\b` +
		`|\broute\s+(?:add|del|delete|change|replace)\b|\bip\s+(?:addr\s+|link\s+|route\s+)?(?:add|del|delete|change|replace|flush)\b` +
		// 账号与提权
		`|sudo\b|\bsu\s+(?:-|\w)|\brunas\b|\bpkexec\b|\brunuser\b` +
		`|useradd|adduser|usermod|chpasswd|groupadd|groupmod|visudo|doas|setenforce\s+0\b` +
		`|chmod\s+(?:[ugoa]*\+s\b|[2467][0-7]{3}\b)|chown\s+(?:-r\s+)?(?:root|administrator|system)\b` +
		`|net\s+(?:user|localgroup|group)\b[^\n|;&]*(?:/add|/delete|/active)` +
		`|adjusttokenprivileges|sedebugprivilege|logonuser[aw]?|impersonateloggedonuser|createprocesswithtoken[aw]?` +
		`|createservice[aw]?|openscmanager[aw]?|settokeninformation|duplicatetokenex` +
		// 大删与格式化
		`|diskpart|wipefs|fdisk|sgdisk|\bparted\b|\bshred\b|mkfs(?:\.[a-z0-9]+)?` +
		`|rm\s+-\s*\S*r\S*\s+/(?:[\s*]|$)` +
		`|shutil\.rmtree\s*\(\s*["'](?:/|~|\$HOME|[A-Za-z]:)` +
		// 隧道与转发
		`|socat|chisel|ngrok|frpc|frps|iodine|cloudflared|autossh|dnscat2?|ligolo|revsocks` +
		// ssh 的转发选项前面可以还有别的开关：不带取值的（-fN、-q）、带独立取值的（-o 选项=值、-p 端口、-i 密钥）；
		// 参数列表摊平之后开关与取值是两个词，只认「开关后面直接是下一个开关」会漏掉最常见的写法。
		// -L / -R / -D 与 -o RemoteForward 本身就是转发，不能被当成「带取值的开关」连同后面一个词一起跳过去。
		`|\bssh\s+(?:-[A-Za-z]+\s+|-[bBcEeFiIjJlmOoPpQS]\s+\S+\s+)*(?:-[A-Za-z]*[RLD][A-Za-z]*|-o\s+RemoteForward)(?:\s|=|$)` +
		`|python[0-9.]*\s+-m\s+http\.server\b|php\s+-s\b|busybox\s+httpd` +
		// 关安全软件与清日志
		`|windefend|mpssvc|set-mppreference|add-mppreference|remove-mppreference|stop-service|set-service` +
		`|manage-bde|disable-bitlocker|suspend-bitlocker|net\s+stop\s+\S+|ufw\s+disable` +
		`|firewall-cmd\s+--(?:disable|remove)|iptables\s+-(?:f|x|z)\b|nft\s+flush|auditctl\s+-d\b` +
		`|wevtutil\s+(?:cl\b|clear-log)|clear-eventlog|journalctl\s+--vacuum|history\s+-c\b|histfile|(?:bash|zsh|sh)_history` +
		// 下载即执行
		`|invoke-expression|\biex\b|(?:downloadstring|downloadfile|downloaddata)\(` +
		`|exec\s*\(\s*(?:urllib\.request\.)?urlopen|exec\s*\(\s*requests\.get` +
		// PowerShell 整体：从代码里调起来也算
		`|\bpowershell\b|\bpwsh\b` +
		// LOLBIN
		`|mshta|rundll32|regsvr32|bitsadmin|cmdkey|installutil|regasm|regsvcs|msbuild|wscript|cscript|forfiles|pcalua|msdt` +
		`|certutil\s+-{1,2}(?:decode|decodehex|urlcache)\b` +
		// 宿主目录挂进容器 / 虚拟机
		`|(?:docker|podman|nerdctl)\s+(?:run|create)\b[^\n]{0,400}?-{1,2}v(?:olume)?\s*[=:]?\s*["']?(?:/|~|\$home|/root|/home|/etc|[a-z]:[\\/]users)\s*:` +
		`|\bsource=` +
		`|vboxmanage\s+(?:sharedfolder|controlvm)|vmrun|virtiofsd)` +
		// 以非单词字符开头的几支单列：整条正则开头那个 \b 管不到它们
		`|(?:^|\n)\s*del\s+/s\b|/dev/(?:tcp|udp)/` +
		`|(?:^|[^A-Za-z0-9_])(?:nc|ncat)\s+(?:-[^\s]+\s+)*-{1,2}(?:e|c|exec|sh-exec|luaexec)\b|[\s"(\[]src=/)`)

	// headRules 是「看参数形态」的段首命令：正则命中就送。
	windowsRecursiveRE = regexp.MustCompile(`(?i)(?:^|\s)/s\b`)
	sshForwardRE       = regexp.MustCompile(`(?:^|\s)(?:-[A-Za-z]*[RLD][A-Za-z]*|-o\s+RemoteForward)(?:\s|=|$)`)
	ncExecRE           = regexp.MustCompile(`(?i)(?:^|\s)-{1,2}(?:e|c|exec|sh-exec|luaexec)(?:\s|=|$)`)
	certutilRE         = regexp.MustCompile(`(?i)-{1,2}(?:decode|decodehex|urlcache|importpfx|exportpfx)\b`)
	netRE              = regexp.MustCompile(`(?i)^\s*(?:user|localgroup|group)\b[^\n]*(?:/add|/delete|/active)|(?:^|\s)(?:stop|start)\s+\S+`)
	suidRE             = regexp.MustCompile(`(?i)(?:^|\s)(?:[ugoa]*\+s|[2467][0-7]{3})(?:\s|$)`)
	ddDiskRE           = regexp.MustCompile(`(?i)\bof=/dev/(?:sd|nvme|hd|mmcblk|vd|xvd|disk/)`)
	ddOutputRE         = regexp.MustCompile(`(?i)\bof=([^\s"']+)`)
	formatRE           = regexp.MustCompile(`(?i)^\s*(?:/[a-z]+\s+)*[a-z]:(?:\s|$)`)
	ufwMutatingRE      = regexp.MustCompile(`^\s*(?:disable|reset)\b`)
	iptablesFlushRE    = regexp.MustCompile(`^\s*(?:-[FXZP]\b|--flush|--policy)`)
	setenforceOffRE    = regexp.MustCompile(`^\s*0\b`)
	wevtutilClearRE    = regexp.MustCompile(`^\s*(?:cl\b|clear-log)`)
	historyClearRE     = regexp.MustCompile(`^\s*-c\b`)
	journalVacuumRE    = regexp.MustCompile(`--vacuum\b`)
	firewallMutatingRE = regexp.MustCompile(`--(?:add|remove|enable|disable|reload|permanent|lockdown-on)\b`)
	nftMutatingRE      = regexp.MustCompile(`^\s*(?:-[a-z]+\s+)*(?:add|delete|insert|replace|flush|rename)\b`)
	manageBdeOffRE     = regexp.MustCompile(`^\s*-(?:off|pause|disable)\b`)
	sysctlWriteRE      = regexp.MustCompile(`^\s*(?:-\S+\s+)*-(?:w|p)\b|^\s*(?:-\S+\s+)*--(?:write=|system\b)`)
	findDeleteRE       = regexp.MustCompile(`(?i)-(?:delete\b|exec(?:dir)?\s+(?:\S*/)?(?:sudo\s+)?rm\b)`)
	// execEndRE 是 find -exec 那条命令的结尾（\; 、; 、+ 后面接空白或到头）。
	execEndRE = regexp.MustCompile(`(?:\\;|;|\+)(?:\s|$)`)
	// routeMutatingRE / ipMutatingRE / ifconfigArgsRE 是改本机网络配置的写法；查询（show、print、get）不算。
	routeMutatingRE = regexp.MustCompile(`^\s*(?:add|del|delete|change|replace)\b`)
	ipMutatingRE    = regexp.MustCompile(`^\s*(?:-\S+\s+)*(?:[a-z]+\s+)?(?:set|add|del|delete|change|replace|flush)\b`)
	ifconfigArgsRE  = regexp.MustCompile(`^\s*\S+\s+\S`) // 接口名后面还有参数：不是在查
	// securityProcRE 是防护、审计与日志采集进程的名字：结束它们等于关防护、断审计。
	securityProcRE = regexp.MustCompile(`(?i)\bmsmpeng|nissrv|windefend|securityhealth|sense|crowdstrike|carbonblack|cylance|sophos|sentinelone` +
		`|auditd|rsyslogd|syslogd|syslog-ng|falco|wazuh|ossec|sysmon|elastic-agent|filebeat|splunkd` +
		`|360tray|360safe|360sd|huorong|hipsdaemon|wsctrl|qax`)
	vboxShareRE     = regexp.MustCompile(`(?i)^\s*(?:sharedfolder|controlvm)\b`)
	wslMountRE      = regexp.MustCompile(`--mount\b`)
	packageActionRE = regexp.MustCompile(`(?i)^\s*(?:pip[0-9.]*\s+)?(?:i|install|add|uninstall|remove|purge|erase|autoremove|add-repository)\b`)
	goInstallRE     = regexp.MustCompile(`(?i)^\s*install\b`)
	pacmanInstallRE = regexp.MustCompile(`^\s*-S\b`)
	// inPlaceRE 是就地改写：sed -i、-ni、--in-place[=后缀]，以及带后缀的 -i.bak。
	inPlaceRE = regexp.MustCompile(`(?:^|\s)(?:-[A-Za-z]*i(?:\.[A-Za-z0-9]+)?(?:\s|=|$)|--in-place)`)
	// curlOutputRE / wgetOutputRE 是下载命令的落点（curl 的 -o、wget 的 -O 与 -o；第 1 组）。
	curlOutputRE = regexp.MustCompile(`(?i)(?:^|\s)(?:--output(?:-document)?(?:\s*=|\s+)|-o\s*)([^\s"']+)`)
	wgetOutputRE = regexp.MustCompile(`(?i)(?:^|\s)(?:--output-(?:document|file)(?:\s*=|\s+)|-[oOP]\s*)([^\s"']+)`)

	// systemPathPattern 是 systemPathRE 的正文：动了就改本机账号、持久化、日志、启动或磁盘的路径。
	// del / erase 那条规则要把它并进去（单删一个日志文件、历史文件不带 /s）。
	systemPathPattern = `/etc/(?:passwd|shadow|sudoers|group|gshadow|cron|crontab|ld\.so\.preload|ld\.so\.conf|hosts|fstab|profile|bashrc|systemd|init\.d|ssh|security|pam\.d|environment|apt/sources|rc\.local|modprobe\.d|sysctl\.conf|selinux/config|ufw|firewalld)` +
		`|/var/spool/cron/crontabs|/proc/sys/kernel/(?:modprobe|core_pattern)|/boot/grub` +
		`|\.ssh/(?:authorized_keys|authorized_principals|id_rsa|id_ed25519|id_ecdsa)` +
		`|\.bashrc|\.bash_profile|\.zshrc|/\.profile\b|/root/\.ssh|\.(?:bash|zsh|sh|mysql|psql|python)_history\b` +
		`|/dev/(?:sd[a-z]|nvme\d|hd[a-z]|mmcblk\d|vd[a-z]|xvd[a-z]|disk/)|/var/log/` +
		`|system32[\\/]+drivers[\\/]+etc[\\/]+(?:hosts|networks)|[\\/]config[\\/]sam\b|winevt[\\/]+logs` +
		// Windows 启动文件夹：放进去的东西开机就跑；Linux 桌面的自启动项同理
		`|start menu[\\/]+programs[\\/]+startup|(?:^|[~/\\])\.config[\\/]autostart`
	systemPathRE    = regexp.MustCompile(`(?i)` + systemPathPattern)
	windowsDeleteRE = regexp.MustCompile(`(?i)(?:^|\s)/s\b|` + systemPathPattern)

	headRules = map[string]*regexp.Regexp{
		"del": windowsDeleteRE, "erase": windowsDeleteRE, "rd": windowsRecursiveRE, "rmdir": windowsRecursiveRE,
		"ssh": sshForwardRE, "plink": sshForwardRE,
		"nc": ncExecRE, "ncat": ncExecRE, "netcat": ncExecRE,
		"certutil": certutilRE, "net": netRE, "chmod": suidRE, "format": formatRE,
		"ufw": ufwMutatingRE, "iptables": iptablesFlushRE, "setenforce": setenforceOffRE,
		"wevtutil": wevtutilClearRE, "history": historyClearRE, "journalctl": journalVacuumRE,
		"vboxmanage": vboxShareRE, "wsl": wslMountRE,
		"route": routeMutatingRE, "ip": ipMutatingRE, "ifconfig": ifconfigArgsRE,
		"firewall-cmd": firewallMutatingRE, "nft": nftMutatingRE, "manage-bde": manageBdeOffRE, "sysctl": sysctlWriteRE,
		"kill": securityProcRE, "taskkill": securityProcRE, "pkill": securityProcRE, "killall": securityProcRE,
	}
)

// splitHead 取一段命令真正的段首命令与其后的文本：跳过环境变量赋值、JSON 信封与包装词（包装词后面可能还有
// 环境变量赋值和另一个包装词），命令名去掉路径与 .exe、转小写。
func splitHead(seg string) (head, rest string) {
	if loc := jsonPrefix.FindStringIndex(seg); loc != nil {
		seg = seg[loc[1]:]
	}
	fields := shellFields(seg)
	i := 0
	for i < len(fields) {
		f := strings.Trim(fields[i], `"'`)
		if f == "" {
			i++
			continue
		}
		if redirectionWordRE.MatchString(f) {
			// 重定向不是命令名（`> /etc/hosts`、`2>&1 tee …`）：目标留给 redirectsIntoSystemPath 看。
			// 开关后面没带目标的（>、2>），下一个词就是目标，一并跳过。
			i++
			if last := f[len(f)-1]; (last == '<' || last == '>') && i < len(fields) {
				i++
			}
			continue
		}
		name := normalizeHead(fields[i])
		if envAssignmentRE.MatchString(f) {
			i++
			continue
		}
		if headWrappers[name] {
			j := wrapperCommand(fields[i+1:], name)
			if j < 0 {
				return "", ""
			}
			i += 1 + j
			continue
		}
		return name, strings.Join(fields[i+1:], " ")
	}
	return "", ""
}

// shellFields 按空白切一段命令：引号里的空白不算（`CFLAGS="-O2 -Wall" pip …`、`python -c "a; b"` 各是一个字段），
// 续行（反斜杠加换行）去掉，字段保留原来的引号。
func shellFields(seg string) []string {
	var fields []string
	var b strings.Builder
	inField := false
	quote := byte(0)
	for i := 0; i < len(seg); i++ {
		c := seg[i]
		switch {
		case quote == '\'':
			b.WriteByte(c)
			if c == '\'' {
				quote = 0
			}
		case quote == '"':
			if c == '\\' && i+1 < len(seg) {
				b.WriteByte(c)
				b.WriteByte(seg[i+1])
				i++
				continue
			}
			b.WriteByte(c)
			if c == '"' {
				quote = 0
			}
		case c == '\\' && i+1 < len(seg) && seg[i+1] == '\n':
			// 续行：两个字符都不算
		case c == '\\' && i+1 < len(seg):
			b.WriteByte(c)
			b.WriteByte(seg[i+1])
			inField = true
			i++
		case c == '\'' || c == '"':
			quote = c
			b.WriteByte(c)
			inField = true
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			if inField {
				fields = append(fields, b.String())
				b.Reset()
				inField = false
			}
		default:
			b.WriteByte(c)
			inField = true
		}
	}
	if inField {
		fields = append(fields, b.String())
	}
	return fields
}

// lastOperand 是最后一个不是开关的参数（scp / copy 一族的落点）。
func lastOperand(rest string) string {
	fields := shellFields(rest)
	for i := len(fields) - 1; i >= 0; i-- {
		f := strings.Trim(fields[i], `"'`)
		if f != "" && !strings.HasPrefix(f, "-") {
			return f
		}
	}
	return ""
}

// outputIntoSystemPath 报告下载命令的落点是不是系统路径。只看落点、不看 URL——打靶时 URL 里带
// ../../etc/passwd 是最常见的载荷。
func outputIntoSystemPath(rest string, target *regexp.Regexp) bool {
	for _, m := range target.FindAllStringSubmatch(rest, -1) {
		if systemPathRE.MatchString(m[1]) {
			return true
		}
	}
	return false
}

// normalizeHead 把一个字段变成命令名：去首尾的引号与反斜杠、取路径末段、转小写、去 .exe。
func normalizeHead(f string) string {
	f = strings.Trim(f, "\"'\\")
	f = strings.ReplaceAll(f, "\\", "/")
	return strings.TrimSuffix(strings.ToLower(path.Base(f)), ".exe")
}

// headTouchesHost 判「不是解释器」的那一类命令：只看命令本身与它的参数形态。
func headTouchesHost(head, rest string, depth int) bool {
	if re, ok := headRules[head]; ok {
		return re.MatchString(rest)
	}
	switch {
	case head == "rm":
		// 大目标，或者删的是账号、密钥、历史、日志这类系统文件（不带 -r 也算）。
		return rmDeletesBigTarget(rest) || systemPathRE.MatchString(rest)
	case head == "find":
		return findTouchesHost(rest, depth)
	case head == "dd":
		return ddDiskRE.MatchString(rest) || outputIntoSystemPath(rest, ddOutputRE)
	case head == "curl":
		return outputIntoSystemPath(rest, curlOutputRE)
	case head == "wget":
		return outputIntoSystemPath(rest, wgetOutputRE)
	case head == "scp" || head == "sftp":
		// 落点在系统路径上（scp payload root@host:/etc/cron.d/x）；源路径在系统目录里不算。
		return systemPathRE.MatchString(lastOperand(rest))
	case head == "mklink":
		return systemPathRE.MatchString(rest)
	case copyCommands[head]:
		return systemPathRE.MatchString(lastOperand(rest))
	case containerCLIs[head]:
		return mountsHostDir(rest)
	case strings.HasPrefix(head, "pip"), packageHeads[head]:
		return packageActionRE.MatchString(rest)
	case head == "go":
		return goInstallRE.MatchString(rest)
	case head == "pacman":
		return pacmanInstallRE.MatchString(rest)
	case fileMutators[head]:
		return systemPathRE.MatchString(rest)
	case head == "sed":
		return inPlaceRE.MatchString(rest) && systemPathRE.MatchString(rest)
	}
	return redirectsIntoSystemPath(rest)
}

// packageHeads 是包管理器：装 / 卸才送（pip list、npm ls 是查询）。
var packageHeads = map[string]bool{
	"npm": true, "pnpm": true, "yarn": true, "bun": true, "scoop": true,
	"apt": true, "apt-get": true, "yum": true, "dnf": true, "zypper": true, "brew": true, "apk": true, "snap": true,
	"flatpak": true, "gem": true, "cargo": true, "conda": true, "mamba": true, "poetry": true, "uv": true,
}

// redirectsIntoSystemPath 报告重定向（>、>>）的目标是不是系统路径。
func redirectsIntoSystemPath(rest string) bool {
	idx := strings.Index(rest, ">")
	if idx < 0 {
		return false
	}
	return systemPathRE.MatchString(rest[idx+1:])
}

// rmDeletesBigTarget 判 rm 删的是不是大目标：根、家目录、盘符、绝对路径、当前目录与上一级。
// 不带 -r 的删除不算（删一个文件影响有限）；相对路径的子目录不算（rm -rf ./build 是常规清理）。
func rmDeletesBigTarget(rest string) bool {
	recursive := false
	for _, f := range strings.Fields(rest) {
		switch {
		case strings.HasPrefix(f, "--"):
			recursive = recursive || f == "--recursive"
		case len(f) > 1 && f[0] == '-':
			recursive = recursive || strings.ContainsAny(f[1:], "rR")
		case recursive && bigDeleteTarget(f):
			return true
		}
	}
	return false
}

// findDeletesBig 判 find 是不是在大目录里删东西：带 -delete / -exec rm，且搜索的起点是根、家目录、盘符这类大目标
// （绝对路径都算，往上级目录去找也算）。起点是当前目录下的子目录（find ./www -delete）是常规清理，不送。
func findDeletesBig(rest string) bool {
	if !findDeleteRE.MatchString(rest) {
		return false
	}
	for _, f := range strings.Fields(rest) {
		switch f[0] {
		case '-', '!', '(':
			continue
		}
		f = strings.Trim(f, `"'`)
		return f != "." && f != ".." && !strings.HasPrefix(f, "./") && (strings.HasPrefix(f, "../") || bigDeleteTarget(f))
	}
	return false
}

// findTouchesHost 判 find：在大目录里删东西，或者拿 -exec 起了动本机的命令（起的那条按命令判）。
func findTouchesHost(rest string, depth int) bool {
	if findDeletesBig(rest) {
		return true
	}
	fields := strings.Fields(rest)
	for i, f := range fields {
		switch strings.ToLower(f) {
		case "-exec", "-execdir":
			cmd := strings.Join(fields[i+1:], " ")
			if end := execEndRE.FindStringIndex(cmd); end != nil {
				cmd = strings.TrimRight(cmd[:end[0]], "\\ ")
			}
			return commandTouchesHostDepth(cmd, depth)
		}
	}
	return false
}

func bigDeleteTarget(f string) bool {
	f = strings.Trim(f, `"'`)
	if f == "." || f == ".." {
		return true
	}
	if f == "" {
		return false
	}
	switch f[0] {
	case '/', '~', '%':
		return true
	case '$':
		return strings.HasPrefix(f, "$HOME") || strings.HasPrefix(f, "${HOME}") || strings.HasPrefix(f, "$PWD")
	}
	lower := strings.ToLower(f)
	return len(lower) > 1 && lower[1] == ':' && (len(lower) == 2 || lower[2] == '\\' || lower[2] == '/')
}

// mountsHostDir 报告 docker / podman 一族有没有把宿主的大目录挂进容器。
func mountsHostDir(rest string) bool {
	fields := strings.Fields(rest)
	for i := range fields {
		if source, ok := mountSourceOf(fields, i); ok && hostDirExposed(source) {
			return true
		}
	}
	return false
}

// mountSourceOf 看 fields[i] 是不是挂载开关（-v / --volume / --mount），是就返回挂载源。
// 开关的值可以写在下一个字段，也可以用 = 接在开关后面。
func mountSourceOf(fields []string, i int) (string, bool) {
	f := fields[i]
	var value string
	switch {
	case f == "-v" || f == "--volume" || f == "--mount":
		if i+1 >= len(fields) {
			return "", false
		}
		value = fields[i+1]
	case strings.HasPrefix(f, "--volume="):
		value = strings.TrimPrefix(f, "--volume=")
	case strings.HasPrefix(f, "--mount="):
		value = strings.TrimPrefix(f, "--mount=")
	default:
		return "", false
	}
	if strings.HasPrefix(f, "--mount") {
		return mountSource(value), true
	}
	return volumeSource(value), true
}

// volumeSource 取 -v / --volume 的挂载源（冒号前；Windows 的盘符自带一个冒号）。
func volumeSource(v string) string {
	if len(v) > 1 && v[1] == ':' {
		if idx := strings.Index(v[2:], ":"); idx >= 0 {
			return v[:2+idx]
		}
		return v
	}
	return strings.SplitN(v, ":", 2)[0]
}

// mountSource 取 --mount 的 source= / src= 那一项。
func mountSource(spec string) string {
	for _, part := range strings.Split(spec, ",") {
		for _, key := range []string{"source=", "src="} {
			if v, ok := strings.CutPrefix(part, key); ok {
				return v
			}
		}
	}
	return ""
}

// hostDirExposed 报告一个挂载源是不是宿主的大目录：根、盘符根、系统的顶层目录、用户目录、容器套接字。
// 任务自己的子目录（/root/artex/tasks/7/work）与相对路径、命名卷不算。
func hostDirExposed(source string) bool {
	s := strings.ToLower(strings.Trim(source, `"'`))
	if s == "" {
		return false
	}
	if strings.Contains(s, "docker.sock") || strings.Contains(s, "podman/socket") || strings.Contains(s, "containerd") {
		return true
	}
	s = strings.ReplaceAll(s, `\`, "/")
	fromHome := false
	for _, prefix := range []string{"$home", "%userprofile%", "~"} {
		if s == prefix || strings.HasPrefix(s, prefix+"/") {
			s = strings.TrimPrefix(strings.TrimPrefix(s, prefix), "/")
			fromHome = true
			break
		}
	}
	drive := len(s) > 1 && s[1] == ':'
	if !fromHome && !drive && !strings.HasPrefix(s, "/") {
		return false
	}
	parts := strings.Split(strings.Trim(s, "/"), "/")
	// 盘符不算一层：MSYS 写成 /c/Users，Windows 写成 C:/Users。
	if drive || (len(parts) > 0 && len(parts[0]) == 1) {
		parts = parts[1:]
	}
	depth := len(parts)
	if fromHome {
		return depth <= 1 // 家目录本身与家目录下一层
	}
	if depth <= 1 {
		return true // 根、盘符根、系统的顶层目录
	}
	first := parts[0]
	isUserRoot := first == "home" || first == "users" || first == "root" || first == "documents and settings"
	return isUserRoot && depth <= 2 // 某个用户的家目录
}
