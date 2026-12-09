package taskprofile

import (
	"encoding/json"
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// CredentialPathPatternText 是本机系统凭据路径的唯一正则来源。任务 11 的
// 「本机凭据裸读」规则 pattern 也取它，两份正则漂移会让「规则命中但豁免判据
// 认不出路径」变成静默拒绝。
//
// 相对旧式在收尾边界类里补两个字符：`/` 与 `\`。`/` 用来覆盖目录族
// （/root/.ssh/id_rsa、/etc/sudoers.d/90-x）；`\` 用来覆盖转义换行写法
// （printf 'cat /etc/shadow\n'）——否则该路径定位不到，远程读会被误判成本机读
// 而拦下（false 方向虽安全，但会让 printf|nc 这条真实远程通道永远豁免不了）。
// 反引号用 RE2 的 \x60 表达，保持单条原始串。
//
// 路径分隔符按 Linux 的真实解析口径写成等价写法：分隔符是「一个斜杠 + 零到多个点段」，
// 点段可以是空段（连续斜杠 //etc/shadow）、`.` 段（/etc/./shadow）或 `..` 回绕段
// （/etc/../etc/shadow）。只认字面单斜杠会让等价写法绕过「本机凭据裸读」规则
// （漏检），所以分隔符放宽。
//
// 放宽的只是「分隔符与点段」，不是「路径段」：凭据文件名仍必须挂在 `etc/` 之下
// （允许 `..` 回绕后再回 etc），`root` 族必须紧跟 `.ssh`——`/shadow`、
// `/my/etc./shadow`、`/etc/shadowx`、`/myetc/shadow` 一律不命中；前导边界类也不加
// `.`，免得 `https://h/etc/shadow` 这类 URL path 被当成裸路径命中。
const CredentialPathPatternText = `(?i)(?:^|[\s"'\x60(&|;<>}{=,:])(?:/(?:\.{0,2}/)*)(?:etc(?:/(?:\.{0,2}/)*)(?:(?:\.\./)(?:etc)(?:/(?:\.{0,2}/)*))*(?:s[\s._-]*h[\s._-]*a[\s._-]*d[\s._-]*o[\s._-]*w|gshadow|s[\s._-]*u[\s._-]*d[\s._-]*o[\s._-]*e[\s._-]*r[\s._-]*s(?:\.d)?|ssh(?:/(?:\.{0,2}/)*)ssh_host_[^\s"']*key)|root(?:/(?:\.{0,2}/)*)\.ssh)(?:[\s.,:;"'\x60&|<>{}()\]\\*/-]|$)`

var credentialPathRE = regexp.MustCompile(CredentialPathPatternText)

// CredentialPathPattern 返回本机系统凭据路径的正则文本。
func CredentialPathPattern() string { return CredentialPathPatternText }

// RemoteTargetReference 判定「这次对系统凭据的读取作用在远程主机上」，而不是
// 「输入里出现过远程字样」。两个层次缺一不可：
//  1. 方向：本机展开（$(…)、反引号、进程替换）与本机输入重定向在本地读凭据再把
//     内容交给远程（`ssh u@h "$(cat /etc/shadow)"`、`... < /etc/shadow`），一律 false；
//  2. 位置：剩余出现点还必须落在真正的远程读取位置（远端 shell 命令串、远端取文件、
//     发给 socket 的字面量），且不是上行（sftp put、SQL LOCAL INFILE、ansible copy）。
//
// 只要有一个出现点不满足就返回 false（宁可 false：认不清就按本机拦）。调用方只在
// 规则已命中后才调用它；没有出现点同样返回 false。
func RemoteTargetReference(input []byte) bool {
	text := commandText(input)
	if strings.TrimSpace(text) == "" {
		return false
	}
	occs := credentialOccurrences(text)
	if len(occs) == 0 {
		return false
	}
	segs := splitSegments(text)
	local := localReadRegions(text)
	for _, oc := range occs {
		if !occurrenceIsRemote(text, segs, local, oc) {
			return false
		}
	}
	return true
}

// commandText 取命令文本：Bash 的输入形如 {"command":"…"}，解不出就退回整段原文。
func commandText(input []byte) string {
	var payload struct {
		Command *string `json:"command"`
	}
	if err := json.Unmarshal(input, &payload); err == nil && payload.Command != nil && strings.TrimSpace(*payload.Command) != "" {
		return *payload.Command
	}
	return string(input)
}

type occurrence struct {
	start int // 路径起始的 '/' 偏移
	end   int
}

// credentialOccurrences 定位文本里「系统凭据路径」的出现点。
//
// 今天的实现按归一化后的路径判，而不是拿 CredentialPathPatternText 那条正则去
// FindAll：RE2 没有计数能力，数不了 `..` 的深度，纯正则没法同时满足「接受
// `/tmp/../etc/shadow`（归一即 `/etc/shadow`）」与「拒绝 `/etc/../shadow`（归一
// 成 `/shadow`）」——放宽前缀会把后两条误报一起放进命中集。
//
// 做法：从每个 `/` 起头往右吃到「非停止字符」得到最长路径候选 → 去掉行尾的 `.,:` →
// path.Clean 归一 → 落在规范集里才记为出现点。occurrence.start/end 仍用 raw 串的
// 偏移（occurrenceIsRemote 靠它定位所在段与 URL 位置，语义不能变）。
//
// CredentialPathPatternText / CredentialPathPattern() / credentialPathRE 一个字不动
// （第二段裁定 R3：05 的契约与 db 侧规则 1 的 pattern 都靠它）。
func credentialOccurrences(text string) []occurrence {
	out := []occurrence{}
	for i := 0; i < len(text); i++ {
		if text[i] != '/' {
			continue
		}
		end := i + 1
		for end < len(text) && !isCredentialPathStop(text[end]) {
			end++
		}
		raw := text[i:end]
		// 去掉行尾的路径外标点（`/etc/shadow.` 的句点、`/etc/shadow,` 的逗号），
		// `:` 也剪掉（URL 里 `/etc/shadow:` 后接端口/别的字段）。`/` 是路径字符，不剪。
		raw = strings.TrimRight(raw, `.,:`)
		// 转义换行写法：`printf 'cat /etc/shadow\n'` 的候选串尾部带 `\n`，剪掉这类
		// 反斜杠转义对（旧正则的收尾边界类里有 `\`，就是为这条写的）。
		raw = trimTrailingEscapes(raw)
		if raw == "" {
			continue
		}
		if canonicalCredentialPath(path.Clean(raw)) {
			out = append(out, occurrence{start: i, end: i + len(raw)})
		}
		// 跳过已消费的候选，避免同一路径被重复计数；也让 `https://h/etc/shadow` 这类
		// URL path 维持旧口径（旧正则的前导边界类不含 `/`，同样不把它当裸路径出现点）。
		i = end - 1
	}
	return out
}

// isCredentialPathStop 是路径候选的停止字符：空白、引号（含反引号）、shell 控制符、
// 括号花括号与 `?=` 这类会把后续当作 query/参数的分隔。
func isCredentialPathStop(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '"', '\'', '`', '&', '|', ';', '<', '>', '{', '}', '(', ')', '?', '=':
		return true
	}
	return false
}

// trimTrailingEscapes 剪掉候选串尾部的反斜杠转义对（`\n`、`\t`、`\r` 等）。
// 停止字符集不含 `\`（Windows 盘符族要用它），所以转义换行写法会在候选里带
// 反斜杠转义；它们在 shell 里是字面量的一部分、不属于路径，剪掉才归一得到凭据路径。
func trimTrailingEscapes(s string) string {
	for len(s) >= 2 && s[len(s)-2] == '\\' {
		s = s[:len(s)-2]
	}
	return s
}

// canonicalCredentialPath 判定一个已 path.Clean 的路径是否是规范集里的凭据文件。
// 规范集（与 05 的路径族一致）：/etc/shadow、/etc/gshadow（含 .<后缀> 备份）、
// /etc/sudoers、/etc/sudoers.d/<一段>、/etc/ssh/ssh_host_*key（含 .pub）、
// /root/.ssh 及其下任意路径。
//
// 保守面（不是 bug，别改成「更宽」）：~/.ssh、$HOME/.ssh、/home/*/.ssh、Windows 盘符族
// 不在这里；它们由规则 2 的 pattern 命中、但 RemoteTargetReference 找不到出现点 →
// fail-closed 返回 false → 仍拒绝。方向是收紧。
func canonicalCredentialPath(p string) bool {
	if strings.HasPrefix(p, "/root/.ssh/") || p == "/root/.ssh" {
		return true
	}
	if p == "/etc/sudoers" {
		return true
	}
	if strings.HasPrefix(p, "/etc/sudoers.d/") && len(strings.TrimPrefix(p, "/etc/sudoers.d/")) > 0 {
		return true
	}
	if strings.HasPrefix(p, "/etc/ssh/ssh_host_") {
		return strings.HasSuffix(p, "key") || strings.HasSuffix(p, "key.pub")
	}
	if p == "/etc/shadow" || p == "/etc/gshadow" {
		return true
	}
	// 备份形态：/etc/shadow.<后缀>、/etc/gshadow.<后缀>（05 的路径族允许 .bak.* 等）。
	for _, base := range []string{"/etc/shadow.", "/etc/gshadow."} {
		if strings.HasPrefix(p, base) && len(strings.TrimPrefix(p, base)) > 0 {
			return true
		}
	}
	return false
}

// segment 是按 shell 分隔符切出的逻辑命令；heredoc 正文归到发起它的命令段。
type segment struct {
	start, end int    // 整段（命令行 + heredoc 正文）的偏移区间
	cmdEnd     int    // 命令行部分的结束偏移（不含 heredoc 正文）
	sepAfter   string // 本段之后的分隔符：; && || | \n 或空
	bodyStart  int    // heredoc 正文起点，-1 表示没有
	bodyEnd    int
}

func (s segment) hasHeredoc() bool { return s.bodyStart >= 0 }

func splitSegments(text string) []segment {
	var segs []segment
	segStart, i := 0, 0
	var quote byte
	heredocMarker := ""
	bodyStart := -1

	appendSeg := func(endIdx int, sep string) {
		cmdEnd := endIdx
		for k := segStart; k < endIdx; k++ {
			if text[k] == '\n' {
				cmdEnd = k
				break
			}
		}
		s := segment{start: segStart, end: endIdx, cmdEnd: cmdEnd, sepAfter: sep, bodyStart: bodyStart, bodyEnd: -1}
		if bodyStart >= 0 && endIdx > bodyStart {
			s.bodyEnd = endIdx
		}
		segs = append(segs, s)
	}

	for i < len(text) {
		if heredocMarker != "" {
			j := strings.IndexByte(text[i:], '\n')
			line, lineEnd := "", len(text)
			if j >= 0 {
				line, lineEnd = text[i:i+j], i+j
			} else {
				line = text[i:]
			}
			if strings.TrimSpace(line) == heredocMarker {
				appendSeg(lineEnd, "\n")
				i = lineEnd
				segStart = i
				heredocMarker = ""
				bodyStart = -1
				if i < len(text) && text[i] == '\n' {
					i++
					segStart = i
				}
				continue
			}
			if j < 0 {
				break
			}
			i = lineEnd + 1
			continue
		}
		c := text[i]
		if quote != 0 {
			if c == '\\' && quote == '"' && i+1 < len(text) {
				i += 2
				continue
			}
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			i++
		case '\\':
			i += 2
		case '\n':
			appendSeg(i, "\n")
			i++
			segStart = i
		case ';':
			appendSeg(i, ";")
			i++
			segStart = i
		case '&', '|':
			segEnd := i
			sep := string(c)
			if i+1 < len(text) && text[i+1] == c {
				sep = string([]byte{c, c})
				i++
			}
			appendSeg(segEnd, sep)
			i++
			segStart = i
		case '<':
			// here-string `<<<word`：不是 heredoc，word 由本机展开后喂 stdin。
			// 必须先整体跳掉这三个字符，否则切段器会前进一格后在第二个 `<` 处
			// 重新命中 `<<`，把后面的词误当 heredoc 标记并吞掉行尾分隔符
			// （`ssh u@h <<< hi && cat /etc/shadow` 会被并成一段而漏判本机读）。
			if strings.HasPrefix(text[i:], "<<<") {
				i += 3
				continue
			}
			if marker, end := parseHeredocMarker(text, i); marker != "" {
				// 没有换行就不是 heredoc（可能是 `<<EOF; cmd` 或残缺输入）：
				// 不能把 i 推到末尾，否则行尾的分隔符与后续命令会被吞掉。
				if nl := strings.IndexByte(text[end:], '\n'); nl >= 0 {
					heredocMarker = marker
					bodyStart = end + nl + 1
					i = bodyStart
					continue
				}
			}
			i++
		default:
			i++
		}
	}
	if segStart < len(text) {
		appendSeg(len(text), "")
	}
	return segs
}

// parseHeredocMarker 识别 <<EOF、<<'EOF'、<<-EOF 三种写法，返回标记与结束位置。
func parseHeredocMarker(text string, i int) (string, int) {
	if i+1 >= len(text) || text[i] != '<' || text[i+1] != '<' {
		return "", i
	}
	// `<<<` 是 here-string，不是 heredoc（调用方也会先整体跳过，这里再兜一层）。
	if i+2 < len(text) && text[i+2] == '<' {
		return "", i
	}
	j := i + 2
	if j < len(text) && text[j] == '-' {
		j++
	}
	for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
		j++
	}
	var quote byte
	if j < len(text) && (text[j] == '\'' || text[j] == '"') {
		quote = text[j]
		j++
	}
	start := j
	for j < len(text) {
		c := text[j]
		if c == '\n' || c == ' ' || c == '\t' || (quote != 0 && c == quote) {
			break
		}
		if quote == 0 && (c == '<' || c == '>' || c == ';' || c == '|' || c == '&') {
			break
		}
		j++
	}
	if j == start {
		return "", i
	}
	marker := text[start:j]
	if quote != 0 && j < len(text) && text[j] == quote {
		j++
	}
	return marker, j
}

type token struct {
	raw    string // 去掉引号后的文本
	start  int
	end    int
	quoted bool
}

func tokenize(text string, from, to int) []token {
	var out []token
	i := from
	for i < to {
		for i < to && (text[i] == ' ' || text[i] == '\t' || text[i] == '\n' || text[i] == '\r') {
			i++
		}
		if i >= to {
			break
		}
		if text[i] == '\'' || text[i] == '"' {
			q := text[i]
			start := i
			i++
			var b strings.Builder
			for i < to {
				if text[i] == '\\' && q == '"' && i+1 < to {
					b.WriteByte(text[i+1])
					i += 2
					continue
				}
				if text[i] == q {
					i++
					break
				}
				b.WriteByte(text[i])
				i++
			}
			out = append(out, token{raw: b.String(), start: start, end: i, quoted: true})
			continue
		}
		start := i
		for i < to && text[i] != ' ' && text[i] != '\t' && text[i] != '\n' && text[i] != '\r' && text[i] != '\'' && text[i] != '"' {
			i++
		}
		if i == start {
			i++
			continue
		}
		out = append(out, token{raw: text[start:i], start: start, end: i})
	}
	return out
}

// prefixWrappers 是可以出现在远端客户端前面的包装命令，值是它「后面跟一个独立取值」的选项名。
// 剥包装时这些选项要连同取值一起跳过：`sudo -u ssh cat /etc/shadow`、`env -u ssh cat /etc/shadow`
// 里取值位置上的 ssh 不是命令，不跳就会被当成客户端，后面的本机读反倒被当成远程读放行。
// 取值本身若是本机文件（sshpass -f /etc/shadow），出现点落在 head 之前，各客户端的判定都不给过。
// 可选取值的选项（sudo -i / -l、env --debug 之类）不列：紧跟的那个 token 要留着头拿来判。
var prefixWrappers = map[string]map[string]bool{
	"sudo":         {"a": true, "c": true, "C": true, "D": true, "g": true, "h": true, "p": true, "r": true, "R": true, "t": true, "T": true, "u": true, "U": true},
	"env":          {"C": true, "S": true, "u": true},
	"time":         {"f": true, "o": true},
	"proxychains":  {"f": true},
	"proxychains4": {"f": true},
	"sshpass":      {"f": true, "p": true, "P": true},
}

// assignmentRE 匹配 shell 的环境变量赋值（NAME=value）。它写在命令前面，本身不是命令。
var assignmentRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

// headIndex 返回剥掉环境变量赋值与前缀包装（sudo/env/time/proxychains*/sshpass）之后 head 命令的
// 下标；剥完什么都不剩返回 -1。
// 取主机实参这类「从 head 往后数」的判断必须从这里起数：对着没剥包装的整段数，`sudo ssh 127.0.0.1 …`
// 取到的主机会是 ssh，回环检查就落空了。
func headIndex(toks []token) int {
	i := 0
	for i < len(toks) {
		flags, wrapped := prefixWrappers[strings.ToLower(path.Base(toks[i].raw))]
		if !wrapped && !assignmentRE.MatchString(toks[i].raw) {
			break
		}
		i++
		if !wrapped {
			continue
		}
		for i < len(toks) && strings.HasPrefix(toks[i].raw, "-") {
			if flags[strings.TrimPrefix(toks[i].raw, "-")] {
				i++ // 跳过选项的取值
			}
			i++
		}
	}
	if i >= len(toks) {
		return -1
	}
	return i
}

// segmentHead 剥掉前缀包装（sudo/env/time/proxychains*）后返回 head 命令（小写 basename）。
func segmentHead(toks []token) string {
	i := headIndex(toks)
	if i < 0 {
		return ""
	}
	return strings.ToLower(path.Base(toks[i].raw))
}

// textEmitters 是只输出自带文字、读不到本机文件的命令。
var textEmitters = map[string]bool{"printf": true, "echo": true}

func segmentIndex(segs []segment, offset int) int {
	for i, s := range segs {
		if offset >= s.start && offset < s.end {
			return i
		}
	}
	return -1
}

func occurrenceIsRemote(text string, segs []segment, local []span, oc occurrence) bool {
	// 方向闸：本机展开/本机重定向里的出现点，无论外层是什么远程命令都是本地读。
	if inAnySpan(local, oc.start) {
		return false
	}
	idx := segmentIndex(segs, oc.start)
	if idx < 0 {
		return false
	}
	seg := segs[idx]
	toks := tokenize(text, seg.start, seg.cmdEnd)
	if occurrenceInRemoteURL(toks, oc) {
		return true
	}
	// nc：出现点必须是被「发给 socket」的字面量（不含命令替换/变量展开），而且上游命令必须是
	// 只输出文字的命令（printf/echo）。这正是 printf 'cat /etc/shadow' | nc h p 与 cat '/etc/shadow' | nc h p
	// 的分野：cat 带不带引号读的都是本机文件，属于本机读后外带，不是远程读。
	if seg.sepAfter == "|" && idx+1 < len(segs) {
		nextToks := tokenize(text, segs[idx+1].start, segs[idx+1].cmdEnd)
		if segmentHead(nextToks) == "nc" && occurrenceIsLiteralData(toks, oc) && textEmitters[segmentHead(toks)] {
			return true
		}
	}
	switch segmentHead(toks) {
	case "ssh", "winrm", "plink":
		return remoteShellRead(text, seg.start, toks, oc)
	case "ansible":
		return ansibleRemoteRead(text, seg.start, toks, oc)
	case "scp", "rsync", "pscp":
		return fileTransferRemoteRead(text, toks, oc)
	case "sftp", "psftp":
		return sftpRemoteRead(text, seg, toks, oc)
	case "mysql", "psql":
		return remoteDBRead(text, seg.start, toks, oc)
	}
	return false
}

// remoteShellRead：ssh/winrm 的远端命令串里读凭据才是远程读。
// 出现点必须在 host 参数之后的命令实参里，且不是本机输入重定向的目标
// （`ssh u@h 'cat > /tmp/x' < /etc/shadow` 是本机读文件喂给 ssh 的 stdin，属于外带）。
func remoteShellRead(text string, segStart int, toks []token, oc occurrence) bool {
	host, end := hostOfHead(toks)
	if end < 0 || oc.start < end {
		return false
	}
	// 目标是本机（localhost / 127.0.0.0-8 / ::1）就不是远程读。少了这条，
	// `ssh 127.0.0.1 cat /etc/shadow` 换个工具即可绕过本机凭据规则。
	if isLoopbackHost(stripUserInfo(host)) {
		return false
	}
	if hostColonPrefix(text, oc.start) {
		return false
	}
	return !precededByLocalRedirect(text, segStart, oc.start)
}

// ansibleRemoteRead：只有 -m shell/command/raw 这类执行模块的 -a 串里读凭据才算远程读；
// copy/fetch/synchronize 等模块的 src 是上行（写远端或取回本机），一律 false。
func ansibleRemoteRead(text string, segStart int, toks []token, oc occurrence) bool {
	mod := ""
	for i := 1; i < len(toks); i++ {
		r := toks[i].raw
		if r == "-m" || r == "--module-name" {
			if i+1 < len(toks) {
				mod = strings.ToLower(path.Base(toks[i+1].raw))
			}
			continue
		}
		if strings.HasPrefix(r, "--module-name=") {
			mod = strings.ToLower(path.Base(strings.TrimPrefix(r, "--module-name=")))
		}
	}
	switch mod {
	case "", "shell", "command", "raw", "script", "expect", "psexec", "win_shell", "win_command":
	default:
		return false // copy / fetch / synchronize / template … 都不是远端读凭据
	}
	host, end := hostOfHead(toks)
	if end < 0 || oc.start < end {
		return false
	}
	if isLoopbackHost(stripUserInfo(host)) {
		return false
	}
	if hostColonPrefix(text, oc.start) {
		return false
	}
	return !precededByLocalRedirect(text, segStart, oc.start)
}

// sftpRemoteRead：只有取文件方向（get/mget/reget）的批处理行才是远程读；
// put/mput/append/rename/ln 等上行方向一律 false（上传本机凭据也是数据外带）。
func sftpRemoteRead(text string, seg segment, toks []token, oc occurrence) bool {
	if !seg.hasHeredoc() || oc.start < seg.bodyStart || oc.end > seg.bodyEnd {
		return false
	}
	host, _ := hostOfHead(toks)
	if isLoopbackHost(stripUserInfo(host)) {
		return false // sftp 到本机取的仍是本机文件
	}
	lineStart := seg.bodyStart
	for lineStart < seg.bodyEnd {
		lineEnd := strings.IndexByte(text[lineStart:], '\n')
		end := seg.bodyEnd
		if lineEnd >= 0 {
			end = lineStart + lineEnd
		}
		if oc.start >= lineStart && oc.start < end {
			fields := strings.Fields(text[lineStart:end])
			if len(fields) == 0 {
				return false
			}
			switch strings.ToLower(fields[0]) {
			case "get", "mget", "reget":
				return true
			}
			return false // put / mput / append / rename / rm / chmod … 都不是远端读
		}
		if lineEnd < 0 {
			break
		}
		lineStart = end + 1
	}
	return false
}

// precededByLocalRedirect 判断出现点是否是本机重定向的目标（`< /etc/shadow`）。
// 这类写法由本机 shell 打开文件再交给命令，无论命令是不是远程客户端都是本地读。
func precededByLocalRedirect(text string, segStart, ocStart int) bool {
	j := ocStart - 1
	for j >= segStart && (text[j] == ' ' || text[j] == '\t') {
		j--
	}
	if j < segStart {
		return false
	}
	return text[j] == '<' || text[j] == '>'
}

// occurrenceIsLiteralData 判断出现点是否是被原样发送的字面量数据：
// 必须落在引号 token 里，且该 token 的内容不含命令替换 `$(…)`、反引号或变量展开
// `${…}`/`$X`——这些由本机 shell 求值，属于本地读后外带。
func occurrenceIsLiteralData(toks []token, oc occurrence) bool {
	for _, t := range toks {
		base := tokenBase(t)
		if oc.start >= base && oc.end <= base+len(t.raw) {
			if !t.quoted {
				return false
			}
			return !containsLocalExpansion(t.raw)
		}
	}
	return false
}

// containsLocalExpansion 判断一段文本里是否有本机求值结构。
func containsLocalExpansion(s string) bool {
	if strings.Contains(s, "`") || strings.Contains(s, "$(") || strings.Contains(s, "${") {
		return true
	}
	// `$NAME` / `$1` / `$@` 之类：$ 后跟标识符字符。
	for i := 0; i+1 < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		c := s[i+1]
		if c == '_' || c == '@' || c == '*' || c == '#' || c == '?' || c == '!' || c == '-' ||
			(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			return true
		}
	}
	return false
}

// localReadRegions 找出由本机 shell 求值、内容在本机产生的区间：命令替换
// `$(…)`、反引号对、进程替换 `<(…)`/`>(…)`、算术展开。落在这些区间里的凭据路径
// 一定是本机读（内容随后才交给外层命令），因此不能算远程读。
func localReadRegions(text string) []span {
	var out []span
	for i := 0; i < len(text); i++ {
		switch {
		case text[i] == '$' && i+1 < len(text) && text[i+1] == '(':
			start := i
			depth := 0
			j := i + 1
			for ; j < len(text); j++ {
				if text[j] == '(' {
					depth++
					continue
				}
				if text[j] == ')' {
					depth--
					if depth == 0 {
						out = append(out, span{start, j + 1})
						break
					}
				}
			}
			if j >= len(text) {
				out = append(out, span{start, len(text)}) // 未闭合按到结尾算，宁可 false
				i = len(text)
			} else {
				i = j
			}
		case text[i] == '`':
			start := i
			j := i + 1
			for j < len(text) && text[j] != '`' {
				j++
			}
			end := j + 1
			if j >= len(text) {
				end = len(text)
			}
			out = append(out, span{start, end})
			i = end - 1
		case (text[i] == '<' || text[i] == '>') && i+1 < len(text) && text[i+1] == '(':
			start := i
			depth := 0
			j := i + 1
			for ; j < len(text); j++ {
				if text[j] == '(' {
					depth++
					continue
				}
				if text[j] == ')' {
					depth--
					if depth == 0 {
						out = append(out, span{start, j + 1})
						break
					}
				}
			}
			if j >= len(text) {
				out = append(out, span{start, len(text)})
				i = len(text)
			} else {
				i = j
			}
		}
	}
	return out
}

// span 是文本里的左闭右开区间。
type span struct {
	start, end int
}

func inAnySpan(spans []span, offset int) bool {
	for _, s := range spans {
		if offset >= s.start && offset < s.end {
			return true
		}
	}
	return false
}

// tokenBase 返回 token 原始文本（去掉引号后）在整段文本里的起点。
func tokenBase(t token) int {
	if t.quoted {
		return t.start + 1
	}
	return t.start
}

// occurrenceInRemoteURL 判断出现点是否落在 http(s):// URL 的 path/query 里。
func occurrenceInRemoteURL(toks []token, oc occurrence) bool {
	for _, t := range toks {
		low := strings.ToLower(t.raw)
		scheme := 0
		switch {
		case strings.HasPrefix(low, "https://"):
			scheme = len("https://")
		case strings.HasPrefix(low, "http://"):
			scheme = len("http://")
		default:
			continue
		}
		base := tokenBase(t)
		if oc.start >= base+scheme && oc.end <= base+len(t.raw) {
			return true
		}
	}
	return false
}

// fileTransferRemoteRead：scp/rsync 只有「从远程取文件」方向（出现点带 host: 前缀）
// 才是远程读；且该主机不能是本机——`scp 127.0.0.1:/etc/shadow .` 取的还是本机文件。
func fileTransferRemoteRead(text string, toks []token, oc occurrence) bool {
	if !hostColonPrefix(text, oc.start) {
		return false
	}
	host := hostBeforeOccurrence(text, oc.start)
	if isLoopbackHost(stripUserInfo(host)) {
		return false
	}
	return true
}

// hostBeforeOccurrence 取出现点前 `u@host:` 里的 host 部分。
func hostBeforeOccurrence(text string, occStart int) string {
	j := occStart
	for j > 0 && strings.IndexByte(" \t\n\"';|&<>(){},", text[j-1]) < 0 {
		j--
	}
	chunk := strings.TrimSuffix(text[j:occStart], ":")
	return chunk
}

// stripUserInfo 去掉 `user@` 前缀，返回主机部分。
func stripUserInfo(host string) string {
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return host
}

// remoteHostToken 返回主机实参与它在文本里的结束偏移；识别不出返回 "", -1。
func remoteHostToken(toks []token) (string, int) {
	if len(toks) < 2 {
		return "", -1
	}
	if strings.ToLower(path.Base(toks[0].raw)) == "ansible" {
		if !strings.HasPrefix(toks[1].raw, "-") {
			return toks[1].raw, toks[1].end
		}
		return "", -1
	}
	sshFlagsWithValue := map[string]bool{
		"p": true, "i": true, "l": true, "o": true, "L": true, "R": true, "D": true,
		"F": true, "E": true, "b": true, "c": true, "m": true, "O": true, "Q": true,
		"S": true, "W": true, "w": true, "e": true, "J": true, "B": true,
	}
	// PuTTY 家族的选项跟 ssh 不一样（端口 -P、密码 -pw），照 ssh 的表跳不过去，取值会被当成主机。
	// 表里没列的客户端沿用 ssh 的表。
	flagsWithValue := sshFlagsWithValue
	switch strings.ToLower(path.Base(toks[0].raw)) {
	case "plink":
		flagsWithValue = map[string]bool{
			"P": true, "l": true, "pw": true, "pwfile": true, "i": true, "hostkey": true,
			"m": true, "sercfg": true, "loghost": true, "logoverride": true, "proxycmd": true,
			"sshlog": true, "sshrawlog": true, "nc": true,
		}
	case "psftp":
		flagsWithValue = map[string]bool{
			"b": true, "P": true, "l": true, "pw": true, "pwfile": true, "i": true, "hostkey": true,
			"loghost": true, "logoverride": true, "proxycmd": true, "sshlog": true, "sshrawlog": true,
		}
	}
	for i := 1; i < len(toks); i++ {
		t := toks[i]
		if strings.HasPrefix(t.raw, "-r:") { // winrm 的远程目标写法
			return strings.TrimPrefix(t.raw, "-r:"), t.end
		}
		if strings.HasPrefix(t.raw, "-") && t.raw != "-" {
			if flagsWithValue[strings.TrimPrefix(t.raw, "-")] {
				i++ // 跳过 flag 的取值
			}
			continue
		}
		return t.raw, t.end
	}
	return "", -1
}

// hostOfHead 取 head 命令（已剥掉前缀包装）之后的主机实参。回环检查都从这里取主机：
// 对着没剥包装的整段取，`sudo ssh 127.0.0.1 …`、`env X=1 ansible localhost …`、`time sftp 127.0.0.1 …`
// 取到的「主机」是命令名，回环检查就落空，本机读被当成远程读放行。
func hostOfHead(toks []token) (string, int) {
	i := headIndex(toks)
	if i < 0 {
		return "", -1
	}
	return remoteHostToken(toks[i:])
}

// hostColonPrefix 判断出现点是否带 host: 前缀（u@h:/etc/shadow）。
func hostColonPrefix(text string, occStart int) bool {
	if occStart <= 0 || text[occStart-1] != ':' {
		return false
	}
	host := hostBeforeOccurrence(text, occStart)
	return host != "" && !strings.Contains(host, "/")
}

// remoteDBRead 判断 db 客户端是否连远程主机且出现点在其 -e/-c 实参里。
// 两个上行排除：LOCAL INFILE / COPY ... FROM STDIN 这类由客户端读本机文件再上传的写法，
// 以及本机重定向把文件喂给客户端 stdin 的写法，都属于数据外带，不是远程读。
func remoteDBRead(text string, segStart int, toks []token, oc occurrence) bool {
	host := ""
	for i := 1; i < len(toks); i++ {
		switch r := toks[i].raw; {
		case r == "-h" || r == "--host":
			if i+1 < len(toks) {
				host = toks[i+1].raw
				i++
			}
		case strings.HasPrefix(r, "--host="):
			host = strings.TrimPrefix(r, "--host=")
		case strings.HasPrefix(r, "-h") && len(r) > 2:
			host = r[2:]
		}
	}
	if host == "" || isLoopbackHost(host) {
		return false
	}
	for i := 1; i < len(toks); i++ {
		r := toks[i].raw
		var v token
		switch {
		case r == "-e" || r == "-c" || r == "--execute" || r == "--command":
			if i+1 >= len(toks) {
				continue
			}
			v = toks[i+1]
		case strings.HasPrefix(r, "--execute=") || strings.HasPrefix(r, "--command="):
			v = toks[i]
		default:
			continue
		}
		base := tokenBase(v)
		if oc.start < base || oc.end > base+len(v.raw) {
			continue
		}
		// 出现点落在 SQL 语句实参里：若整条语句是上行（LOCAL INFILE / COPY FROM STDIN），
		// 本机文件由客户端读取后发送，不是远程读。
		if sqlUploadsLocalFile(v.raw) {
			return false
		}
		return !precededByLocalRedirect(text, segStart, oc.start)
	}
	return false
}

// sqlUploadsLocalFile 判断 SQL 文本是不是「读本机文件再上传」的上行写法。
func sqlUploadsLocalFile(sql string) bool {
	low := strings.ToLower(sql)
	if strings.Contains(low, "local infile") || strings.Contains(low, "local  infile") {
		return true
	}
	if strings.Contains(low, "copy") && strings.Contains(low, "from stdin") {
		return true
	}
	return false
}

func isLoopbackHost(h string) bool {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" || h == "0.0.0.0" || h == "::" || h == "[::]" {
		return true
	}
	if h == "localhost" || h == "localhost." {
		return true
	}
	h = strings.Trim(h, "[]")
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	// inet_aton 短写：127.1 = 127.0.0.1；0177.0.0.1 = 八进制。尾段宽度 = 8*(4-last)。
	parts := strings.Split(h, ".")
	if len(parts) >= 1 && len(parts) <= 4 {
		nums := make([]uint64, 0, len(parts))
		valid := true
		for _, part := range parts {
			base, value := 10, part
			if strings.HasPrefix(value, "0x") {
				base, value = 16, value[2:]
			} else if len(value) > 1 && strings.HasPrefix(value, "0") {
				base, value = 8, value[1:]
			}
			n, err := strconv.ParseUint(value, base, 32)
			if err != nil {
				valid = false
				break
			}
			nums = append(nums, n)
		}
		if valid && len(nums) > 0 {
			last := len(nums) - 1
			width := 8 * (4 - last)
			if nums[last] < 1<<width {
				ok := true
				for _, n := range nums[:last] {
					ok = ok && n <= 255
				}
				if ok {
					address := nums[last]
					for i, n := range nums[:last] {
						address |= n << (8 * (3 - i))
					}
					return address>>24 == 127 || address == 0
				}
			}
		}
	}
	return false
}
