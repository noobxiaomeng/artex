package server

// 粘贴解析器：把 Burp「Copy as raw」原始报文或 curl 命令解析成结构化请求。
//
// 按 zym200422/ARTEX 的 server/replay.go 里的解析器移植（用例照搬，见 replay_parse_test.go）。
// 只解析、不发包：解析结果交给请求重发的编辑器，发送仍然只走 POST /api/repeater/send 那一条路
// （拨号期防护、拒绝跨主机重定向都在那里）。与同事的实现相比改了两处：
//   - 头部保留出现顺序（他的是 map，顺序随机会丢），还原成原始报文时 Host 仍在第一行；
//   - 报文里的请求目标是完整地址时，Host 取地址里的主机（真正要连的那台），而不是 Host 头。

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

const (
	replayMaxInputSize = 2 << 20 // 粘贴的报文上限 2 MiB，与请求重发的请求体上限一致
	replayListLimit    = 50      // 留档列表默认条数
	replayListMax      = 200
)

// ReplayParsed 是解析后的结构化请求。
type ReplayParsed struct {
	Format      string            `json:"format"` // burp|curl
	Scheme      string            `json:"scheme"` // http|https
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	Host        string            `json:"host"` // 要连的主机名（不带端口）
	Headers     map[string]string `json:"headers"`
	HeaderNames []string          `json:"header_names"` // 头部出现顺序
	Body        string            `json:"body"`
	ContentType string            `json:"content_type,omitempty"`
}

type replayParseReq struct {
	Format string `json:"format"` // ""/"auto" = 自动识别
	Input  string `json:"input"`
	Scheme string `json:"scheme"` // ""/"auto" = 按报文推断
}

// Go 的 regexp 不支持反向引用，引号参数用「双引号段 | 单引号段」两个分支匹配。
// 引号前允许一个 `$`：bash 的「Copy as cURL」会给正文加 ANSI-C 引号（$'...'）。
// 正文还接受不带引号的写法（-d a=1）；头部值通常带空格，只认带引号的。
var (
	curlHeaderRe  = regexp.MustCompile(`(?:^|\s)-{1,2}(?:header|H)\s+\$?(?:"([^"]*)"|'([^']*)')`)
	curlAllDataRe = regexp.MustCompile(`(?:^|\s)-{1,2}(?:data(?:-raw|-binary|-urlencode)?|d)\s+(?:\$?(?:"([\s\S]*?)"|'([\s\S]*?)')|([^\s'"$]+))`)
	curlMethodRe  = regexp.MustCompile(`(?:^|\s)(?:-X|--request)\s+([A-Za-z]+)`)
	requestLineRe = regexp.MustCompile(`^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE|CONNECT)\s+\S+(\s+HTTP/[\d.]+)?\s*$`)
	curlWordRe    = regexp.MustCompile(`(^|[\s$])(sudo\s+)?curl(\.exe)?\s`)
	curlFlagsRe   = regexp.MustCompile(`(?m)(^|\s)(-X|--request|-H|--header|-d|--data[a-z-]*)\s`)
	headerNameRe  = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
)

// detectReplayFormat 自动识别输入格式。
//
// 判据（按可靠性排序）：
//  1. 首行是 `METHOD /path HTTP/1.x` → Burp 原始报文
//  2. 首行/首个非空 token 是 curl 且不含请求行 → curl 命令
//  3. 出现 `-X` / `--data` / `-H` 等 curl 参数 → curl
//
// 默认按 Burp 处理（用户粘贴最多的就是报文）。
func detectReplayFormat(text string) string {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return "burp"
	}
	firstLine := trimmed
	if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
		firstLine = firstLine[:idx]
	}
	if requestLineRe.MatchString(strings.TrimSpace(firstLine)) {
		return "burp"
	}
	lowered := strings.ToLower(trimmed)
	head := lowered
	if len(head) > 200 {
		head = head[:200]
	}
	if curlWordRe.MatchString(head) {
		return "curl"
	}
	if !strings.Contains(lowered, "http/") && curlFlagsRe.MatchString(trimmed) {
		return "curl"
	}
	return "burp"
}

// parseReplayInput 自动识别 Burp 原始报文 / curl 命令并解析为结构化请求。
func parseReplayInput(format, input, scheme string) (ReplayParsed, error) {
	text := strings.ReplaceAll(input, "\r\n", "\n")
	if strings.TrimSpace(text) == "" {
		return ReplayParsed{}, fmt.Errorf("输入为空")
	}
	f := strings.ToLower(strings.TrimSpace(format))
	if f == "" || f == "auto" {
		f = detectReplayFormat(text)
	}
	switch f {
	case "curl":
		return parseCurl(text, scheme)
	case "burp":
		return parseBurp(text, scheme)
	default:
		return ReplayParsed{}, fmt.Errorf("不支持的格式：%s（可选 burp / curl / auto）", format)
	}
}

// parseBurp 解析 Burp「Copy as raw」报文：
//
//	POST /path HTTP/1.1
//	Host: example.com
//	Header: value
//
//	body
//
// 头部与正文以第一个空行分隔；漏了空行时，第一条不像头部的行起算正文。
func parseBurp(text, scheme string) (ReplayParsed, error) {
	lines := strings.Split(text, "\n")
	requestLine := strings.TrimSpace(lines[0])
	parts := strings.Fields(requestLine)
	if len(parts) < 2 {
		return ReplayParsed{}, fmt.Errorf("请求行无法解析（应为 METHOD /path HTTP/1.1）：%s", requestLine)
	}
	method := strings.ToUpper(parts[0])
	target := parts[1]

	headers := map[string]string{}
	names := make([]string, 0, 8)
	bodyStart := len(lines)
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			bodyStart = i + 1
			break
		}
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue // 折行头部忽略（obs-fold 已废弃）
		}
		idx := strings.Index(line, ":")
		if idx <= 0 || !headerNameRe.MatchString(line[:idx]) {
			bodyStart = i // 头部后面漏了空行：从这里起是正文
			break
		}
		key := strings.TrimSpace(line[:idx])
		value := strings.TrimSpace(line[idx+1:])
		addReplayHeader(headers, &names, key, value)
	}
	body := ""
	if bodyStart < len(lines) {
		body = strings.Join(lines[bodyStart:], "\n")
	}

	sch := normalizeReplayScheme(scheme)
	if strings.HasPrefix(strings.ToLower(target), "http://") || strings.HasPrefix(strings.ToLower(target), "https://") {
		// 请求行里就是完整地址（代理抓到的 absolute-form）：要连的主机以它为准。
		u, err := url.Parse(target)
		if err != nil || u.Host == "" {
			return ReplayParsed{}, fmt.Errorf("请求行里的地址无法解析：%s", target)
		}
		if sch == "" {
			sch = strings.ToLower(u.Scheme)
		}
		return ReplayParsed{
			Format: "burp", Scheme: sch, Method: method, URL: target, Host: hostOnly(u.Host),
			Headers: headers, HeaderNames: names, Body: body,
			ContentType: replayHeaderValue(headers, "content-type"),
		}, nil
	}

	host := replayHeaderValue(headers, "host")
	if host == "" {
		return ReplayParsed{}, fmt.Errorf("缺少 Host 头，无法确定目标")
	}
	if sch == "" {
		sch = "http" // 原始报文不带协议，没指定就按明文 HTTP
	}
	if !strings.HasPrefix(target, "/") {
		target = "/" + target
	}
	return ReplayParsed{
		Format: "burp", Scheme: sch, Method: method, URL: sch + "://" + host + target, Host: hostOnly(host),
		Headers: headers, HeaderNames: names, Body: body,
		ContentType: replayHeaderValue(headers, "content-type"),
	}, nil
}

// parseCurl 解析 curl 命令（支持 -X/-H/-d/--data-raw/--data-binary/--data-urlencode）。
//
// --data-urlencode 的语义是「这条 data 做 URL 编码后作为表单字段」，多个 data 段
// 用 & 连接（curl 就是这么拼的）。
func parseCurl(text, scheme string) (ReplayParsed, error) {
	dataParts := curlAllDataRe.FindAllStringSubmatch(text, -1)
	bodies := make([]string, 0, len(dataParts))
	for _, m := range dataParts {
		raw := replayUnescapeShell(firstReplayGroup(m[1:]))
		if raw != "" {
			bodies = append(bodies, raw)
		}
	}
	body := strings.Join(bodies, "&")

	headers := map[string]string{}
	names := make([]string, 0, 8)
	for _, m := range curlHeaderRe.FindAllStringSubmatch(text, -1) {
		raw := replayUnescapeShell(firstReplayGroup(m[1:]))
		if idx := strings.Index(raw, ":"); idx > 0 {
			addReplayHeader(headers, &names, strings.TrimSpace(raw[:idx]), strings.TrimSpace(raw[idx+1:]))
		}
	}

	method := ""
	if m := curlMethodRe.FindStringSubmatch(text); len(m) > 1 {
		method = strings.ToUpper(m[1])
	}

	rawURL := curlRequestURL(curlTokens(text))
	if rawURL == "" {
		return ReplayParsed{}, fmt.Errorf("未找到 URL（curl 命令需包含完整 http(s):// 地址）")
	}
	parsedURL, err := url.Parse(rawURL)
	if err != nil || parsedURL.Host == "" {
		return ReplayParsed{}, fmt.Errorf("URL 无法解析：%s", rawURL)
	}
	sch := normalizeReplayScheme(scheme)
	if sch == "" {
		sch = parsedURL.Scheme
	}
	if sch != "http" && sch != "https" {
		return ReplayParsed{}, fmt.Errorf("不支持的协议：%s", parsedURL.Scheme)
	}
	if method == "" {
		if body != "" {
			method = "POST"
		} else {
			method = "GET"
		}
	}
	if body != "" && replayHeaderValue(headers, "content-type") == "" && !strings.Contains(text, "--data-urlencode") {
		addReplayHeader(headers, &names, "Content-Type", "application/x-www-form-urlencoded")
	}
	if replayHeaderValue(headers, "host") == "" {
		addReplayHeader(headers, &names, "Host", parsedURL.Host)
	}
	return ReplayParsed{
		Format: "curl", Scheme: sch, Method: method, URL: rawURL, Host: parsedURL.Hostname(),
		Headers: headers, HeaderNames: names, Body: body,
		ContentType: replayHeaderValue(headers, "content-type"),
	}, nil
}

// curlTokens 把 curl 命令行切成 shell 词（去引号、去 `$'…'` 的 `$`、去续行）。
//
// 取请求 URL 必须先做这一步而不是用正则抹「标志+取值」：curl 允许短选项贴值
// （-H'…'、-H"…"、-d'{…}'、-H=…）、长选项用等号（--header=…），还允许带取值的
// 开关比 -H/-d 多得多（-e/--referer、-x/--proxy、-b、-A、-o、-T、--url、--resolve…）。
// 只按「-H 后必须空白」的形态抹段，上述写法仍会把头部/正文/代理里的地址取成请求
// URL——重发时带 Cookie/Authorization 的请求就被发到那个主机去（审计 go-server-7-k1）。
func curlTokens(text string) []string {
	var out []string
	var cur strings.Builder
	started := false
	flush := func() {
		if started {
			out = append(out, cur.String())
			cur.Reset()
			started = false
		}
	}
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			flush()
		case '\\':
			// 续行与转义：反斜杠吃掉一个换行（续行），否则原样保留下一个字符。
			if i+1 < len(text) {
				i++
				if text[i] != '\n' && text[i] != '\r' {
					cur.WriteByte(text[i])
					started = true
				}
			}
		case '\'':
			started = true
			i++
			for ; i < len(text) && text[i] != '\''; i++ {
				cur.WriteByte(text[i])
			}
		case '"':
			started = true
			i++
			for ; i < len(text) && text[i] != '"'; i++ {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				cur.WriteByte(text[i])
			}
		case '$':
			// bash 的 ANSI-C 引号 $'…'：$ 与引号之间没有内容，丢掉这个 $。
			if i+1 < len(text) && text[i+1] == '\'' {
				started = true
			} else {
				cur.WriteByte(c)
				started = true
			}
		default:
			cur.WriteByte(c)
			started = true
		}
	}
	flush()
	return out
}

// curlValueFlags 是 curl 里「吃掉下一个词作为取值」的开关（短/长两种写法）。
// 取值本身可能是完整地址（-e/--referer、-x/--proxy、-b、-A、-o、-T、--url、
// --resolve、--connect-to…），所以取请求 URL 时必须整对跳过。
var curlValueFlags = map[string]bool{
	"-A": true, "--user-agent": true,
	"-b": true, "--cookie": true,
	"-c": true, "--cookie-jar": true,
	"-d": true, "--data": true, "--data-raw": true, "--data-binary": true, "--data-urlencode": true, "--data-ascii": true,
	"-D": true, "--dump-header": true,
	"-e": true, "--referer": true,
	"-F": true, "--form": true, "--form-string": true,
	"-H": true, "--header": true,
	"-K": true, "--config": true,
	"-m": true, "--max-time": true,
	"-o": true, "--output": true,
	"-T": true, "--upload-file": true,
	"-u": true, "--user": true,
	"-w": true, "--write-out": true,
	"-x": true, "--proxy": true,
	"-X": true, "--request": true,
	"--url": true, "--resolve": true, "--connect-to": true,
	"--connect-timeout": true, "--cacert": true, "--capath": true, "--cert": true, "--key": true,
	"--proxy-user": true, "--retry": true, "--limit-rate": true,
	"--interface": true, "--dns-servers": true, "--unix-socket": true, "--abstract-unix-socket": true,
	// 其余「吃掉下一个词」的开关：取值本身也可能是完整地址，漏掉就会把地址取成
	// 请求目标（第 3 轮复审）。
	"--doh-url": true, "--trace": true, "--trace-ascii": true, "--request-target": true,
	"--ipfs-gateway": true, "--netrc-file": true, "--libcurl": true, "--max-redirs": true,
	"--preproxy": true, "--proxy1.0": true, "--socks4": true, "--socks5": true,
	"--socks4a": true, "--socks5-hostname": true, "--noproxy": true, "--cert-type": true,
	"--key-type": true, "--ciphers": true, "--tls-max": true, "--output-dir": true,
	"--retry-delay": true, "--retry-max-time": true, "--header-file": true,
}

// curlIsURL 判断一个词是否是要连的 http(s) 地址。
func curlIsURL(tok string) bool {
	low := strings.ToLower(tok)
	return strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://")
}

// curlRequestURL 从 curl 命令的词序列里取请求目标：跳过所有「开关 + 取值」，取第一个
// 不是取值的 http(s) 地址；没有就返回空串。
func curlRequestURL(tokens []string) string {
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if curlIsFlagPrefix(tok) {
			flag, inline, hasInline := splitCurlFlag(tok)
			if flag == "--url" {
				// --url 的取值就是请求目标（它自己不是「别的开关的取值」）。
				if hasInline {
					if curlIsURL(inline) {
						return inline
					}
				} else if i+1 < len(tokens) && curlIsURL(tokens[i+1]) {
					return tokens[i+1]
				}
			}
			if curlValueFlags[flag] && !hasInline {
				i++ // 取值是下一个词：整对跳过
			}
			continue
		}
		if curlIsURL(tok) {
			return tok
		}
	}
	return ""
}

// curlIsFlagPrefix 判断一个词是否以 curl 开关开头。
func curlIsFlagPrefix(tok string) bool {
	return len(tok) > 1 && tok[0] == '-'
}

// splitCurlFlag 拆开一个开关词，返回规范化的开关名、贴附的取值、以及是否有贴附取值。
//
// 形态：-H '…'（词就是 -H）｜-H'…'（取值已由词法切分并进来）｜-H=…｜--header=…
//
// 合并短选项（-sXPOST、-sSXPATCH、-kL）按 curl 的语义拆：从左往右扫，第一个
// 「带取值」的字母吃掉其后全部作为取值（-sXPOST = -s + -X POST）；没有带取值的
// 字母时，这些字母都是无取值开关，取最后一个（-sS / -kL）。
// 第 3 轮复审：旧实现只检查第 2 个字母、否则取最后一个字母，于是 -sXPOST 被读成
// -T（upload-file，带取值），把后面的真实 URL 当 -T 的取值吃掉。
func splitCurlFlag(tok string) (flag, value string, hasValue bool) {
	if strings.HasPrefix(tok, "--") {
		if idx := strings.IndexByte(tok, '='); idx >= 0 {
			return tok[:idx], tok[idx+1:], true
		}
		return tok, "", false
	}
	// 短选项：-H=… / -H… ；-sS 这种合并开关按 curl 的规则拆。
	if len(tok) > 2 {
		if tok[2] == '=' {
			return tok[:2], tok[3:], true
		}
		for i := 1; i < len(tok); i++ {
			if isCurlShortValueFlag(tok[i]) {
				// flag 必须是命中的那个字母（-sx → -x、-sXPOST → -X），不是 tok[:2]：
				// 带取值的字母不在第一位、取值又是下一个词时，用 tok[:2] 会把 -s / -k
				// 这类无取值开关当 flag，curlRequestURL 判不出它吃下一个词，于是把代理
				// / Referer 取值当成请求目标（第 4 轮复审）。
				flag := "-" + string(tok[i])
				if rest := tok[i+1:]; rest != "" {
					return flag, rest, true
				}
				return flag, "", false
			}
		}
		// 合并的无取值开关（-sS、-kL）：取最后一个字符判断。
		last := tok[len(tok)-1]
		return "-" + string(last), "", false
	}
	return tok, "", false
}

// isCurlShortValueFlag 报告一个短选项字母是否是「带取值」的开关。
func isCurlShortValueFlag(c byte) bool {
	return curlValueFlags["-"+string(c)]
}

// addReplayHeader 记一个头：同名只留一条，Cookie 用「; 」连、其余用「, 」连（与前端
// parseHeadersText 同口径）；出现顺序以第一次为准。
func addReplayHeader(headers map[string]string, names *[]string, key, value string) {
	for _, existing := range *names {
		if strings.EqualFold(existing, key) {
			sep := ", "
			if strings.EqualFold(key, "cookie") {
				sep = "; "
			}
			headers[existing] = headers[existing] + sep + value
			return
		}
	}
	headers[key] = value
	*names = append(*names, key)
}

// replayParsedToRawRequest 把解析结果还原成 Burp 原始报文（请求行用 origin-form），
// 写进请求重发的编辑器；头部按出现顺序输出。
func replayParsedToRawRequest(p ReplayParsed) string {
	var b strings.Builder
	b.WriteString(p.Method)
	b.WriteByte(' ')
	b.WriteString(replayOriginForm(p.URL))
	b.WriteString(" HTTP/1.1\n")
	names := p.HeaderNames
	if len(names) == 0 {
		names = make([]string, 0, len(p.Headers))
		for name := range p.Headers {
			names = append(names, name)
		}
	}
	for _, name := range names {
		b.WriteString(name)
		b.WriteString(": ")
		b.WriteString(p.Headers[name])
		b.WriteByte('\n')
	}
	if p.Body != "" {
		b.WriteByte('\n')
		b.WriteString(p.Body)
	}
	return b.String()
}

// replayOriginForm 取地址里的请求目标（路径与查询，原样不规范化）；没有就给 "/"。
func replayOriginForm(rawURL string) string {
	sep := strings.Index(rawURL, "://")
	if sep < 0 {
		return "/"
	}
	rest := rawURL[sep+3:]
	if idx := strings.IndexAny(rest, "/?#"); idx >= 0 {
		rest = rest[idx:]
	} else {
		rest = "/"
	}
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	if rest == "" || rest == "?" {
		return "/"
	}
	return rest
}

// firstReplayGroup 取第一个非空捕获组（多引号分支匹配后只有一个分支命中）。
func firstReplayGroup(groups []string) string {
	for _, g := range groups {
		if g != "" {
			return g
		}
	}
	return ""
}

func replayUnescapeShell(s string) string {
	return strings.NewReplacer(`\n`, "\n", `\r`, "\r", `\t`, "\t", `\"`, `"`, `\'`, `'`, `\\`, `\`).Replace(s)
}

func normalizeReplayScheme(scheme string) string {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "http":
		return "http"
	case "https":
		return "https"
	}
	return ""
}

func hostOnly(host string) string {
	if i := strings.LastIndex(host, ":"); i > 0 && !strings.Contains(host[i:], "]") {
		return strings.Trim(host[:i], "[]")
	}
	return strings.Trim(host, "[]")
}

func replayHeaderValue(headers map[string]string, key string) string {
	for k, v := range headers {
		if strings.EqualFold(k, key) {
			return v
		}
	}
	return ""
}
